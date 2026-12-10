package scanning

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	_ "modernc.org/sqlite" // the SQLite driver, written in Go
)

// identification is the outcome of confirming Java identities.
type identification struct {
	sbom          []byte   // Syft's JSON after identification
	fromDatabase  []string // IDs of artifacts renamed from the Java database
	unconfirmed   []string // IDs of Java artifacts whose identity is not confirmed
	databaseError error    // set when the Java database could not be read
}

type mavenCoordinates struct{ group, artifact, version string }

func (c mavenCoordinates) purl() string {
	return "pkg:maven/" + url.PathEscape(c.group) + "/" + url.PathEscape(c.artifact) + "@" + url.PathEscape(c.version)
}

// openDatabase opens a database of a pinned snapshot, which is never written.
func openDatabase(path string) (*sql.DB, error) {
	if _, err := os.Stat(path); err != nil {
		return nil, err
	}
	absolute, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	location := url.URL{Scheme: "file", Path: absolute, RawQuery: "mode=ro&immutable=1"}
	return sql.Open("sqlite", location.String())
}

// javaDatabase looks archives up by digest, opening the database when first
// needed.
type javaDatabase struct {
	path string
	db   *sql.DB
}

func (j *javaDatabase) lookup(ctx context.Context, sha1 []byte) (mavenCoordinates, bool, error) {
	if j.db == nil {
		db, err := openDatabase(j.path)
		if err != nil {
			return mavenCoordinates{}, false, err
		}
		j.db = db
	}
	var found mavenCoordinates
	err := j.db.QueryRowContext(ctx,
		`SELECT a.group_id, a.artifact_id, i.version FROM indices i
		 JOIN artifacts a ON a.id = i.artifact_id WHERE i.sha1 = ?`, sha1,
	).Scan(&found.group, &found.artifact, &found.version)
	if errors.Is(err, sql.ErrNoRows) {
		return mavenCoordinates{}, false, nil
	}
	return found, err == nil, err
}

func (j *javaDatabase) close() {
	if j.db != nil {
		_ = j.db.Close()
	}
}

// decodeDocument reads a JSON document to be rewritten, keeping every number as
// written.
func decodeDocument(data []byte) (map[string]any, error) {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	var document map[string]any
	if err := decoder.Decode(&document); err != nil {
		return nil, err
	}
	return document, nil
}

func encodeDocument(document map[string]any) ([]byte, error) {
	var buffer bytes.Buffer
	encoder := json.NewEncoder(&buffer)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(document); err != nil {
		return nil, err
	}
	return buffer.Bytes(), nil
}

// text follows keys into nested objects and returns the string there, if any.
func text(value any, keys ...string) string {
	for _, key := range keys {
		object, _ := value.(map[string]any)
		value = object[key]
	}
	s, _ := value.(string)
	return s
}

// javaMetadata is the part of a Java artifact's metadata that identifies it.
type javaMetadata struct {
	PomProperties struct {
		GroupID string `json:"groupId"`
	} `json:"pomProperties"`
	PomProject struct {
		GroupID string `json:"groupId"`
	} `json:"pomProject"`
	Digest []struct {
		Algorithm string `json:"algorithm"`
		Value     string `json:"value"`
	} `json:"digest"`
}

// archiveDigest is the SHA-1 Syft records for an archive.
func (m javaMetadata) archiveDigest() ([]byte, bool) {
	for _, digest := range m.Digest {
		if digest.Algorithm == "sha1" {
			value, err := hex.DecodeString(digest.Value)
			return value, err == nil && len(value) == 20
		}
	}
	return nil, false
}

// identifyJava confirms the identity of each Java artifact of Syft's document:
// from its own Maven metadata, else by its digest in the Java database, whose
// names then replace Syft's in the document it is given. syft is the document
// as Syft wrote it, which is returned as it is unless a package was renamed.
//
// @spec SCAN-JAVA-001, SCAN-JAVA-002, SCAN-JAVA-004, SCAN-JAVA-005, SCAN-CAT-001, SCAN-CAT-012
// @spec RESULT-INPUT-013
func identifyJava(ctx context.Context, document *syftJSON, syft []byte, snapshot string) (identification, error) {
	database := &javaDatabase{path: filepath.Join(snapshot, "trivy", "java-db", "trivy-java.db")}
	defer database.close()

	out := identification{sbom: syft}
	renamed := map[string]mavenCoordinates{}
	for i := range document.Artifacts {
		artifact := &document.Artifacts[i]
		if artifact.Type != "java-archive" && artifact.Type != "jenkins-plugin" {
			continue
		}
		var metadata javaMetadata
		// Metadata of an unexpected shape identifies nothing.
		_ = json.Unmarshal(artifact.Metadata, &metadata)
		if metadata.PomProperties.GroupID != "" || metadata.PomProject.GroupID != "" {
			continue
		}
		if digest, ok := metadata.archiveDigest(); ok && out.databaseError == nil {
			found, known, err := database.lookup(ctx, digest)
			if ctx.Err() != nil {
				return identification{}, ctx.Err()
			}
			out.databaseError = err
			if known {
				artifact.Name, artifact.Version, artifact.PURL, artifact.CPEs = found.artifact, found.version, found.purl(), nil
				renamed[artifact.ID] = found
				out.fromDatabase = append(out.fromDatabase, artifact.ID)
				continue
			}
		}
		out.unconfirmed = append(out.unconfirmed, artifact.ID)
	}
	if len(renamed) > 0 {
		var err error
		if out.sbom, err = rename(syft, renamed); err != nil {
			return identification{}, err
		}
	}
	return out, nil
}

// rename writes Syft's document with the renamed artifacts, keeping everything
// else as Syft wrote it. It is the only reason to decode the document a second
// time.
func rename(syft []byte, renamed map[string]mavenCoordinates) ([]byte, error) {
	document, err := decodeDocument(syft)
	if err != nil {
		return nil, err
	}
	artifacts, _ := document["artifacts"].([]any)
	for _, entry := range artifacts {
		artifact, _ := entry.(map[string]any)
		if found, ok := renamed[text(artifact, "id")]; ok {
			artifact["name"], artifact["version"], artifact["purl"] = found.artifact, found.version, found.purl()
			artifact["cpes"] = []any{}
		}
	}
	return encodeDocument(document)
}

// markIdentified records in the CycloneDX document which components were named
// from the Java database.
//
// @spec SCAN-JAVA-003
func markIdentified(cycloneDX []byte, artifactIDs []string) ([]byte, error) {
	if len(artifactIDs) == 0 {
		return cycloneDX, nil
	}
	document, err := decodeDocument(cycloneDX)
	if err != nil {
		return nil, err
	}
	// Syft ends each component's reference with the artifact's ID.
	byID := map[string]map[string]any{}
	components, _ := document["components"].([]any)
	for _, entry := range components {
		component, _ := entry.(map[string]any)
		if _, id, found := strings.Cut(text(component, "bom-ref"), "package-id="); found {
			id, _, _ = strings.Cut(id, "&")
			byID[id] = component
		}
	}
	for _, id := range artifactIDs {
		component, ok := byID[id]
		if !ok {
			return nil, fmt.Errorf("the SBOM has no component for artifact %q", id)
		}
		properties, _ := component["properties"].([]any)
		component["properties"] = append(properties, map[string]any{"name": "whalewatch:identity", "value": "java-db"})
	}
	return encodeDocument(document)
}
