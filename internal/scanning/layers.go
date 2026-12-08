package scanning

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unicode"
)

type descriptor struct {
	Digest string `json:"digest"`
}

// readLayers reads the layer digests of an image held as an OCI layout.
//
// @spec SCAN-XLAT-012
func readLayers(layout string) (layerDigests, error) {
	var index struct {
		Manifests []descriptor `json:"manifests"`
	}
	if err := readJSON(filepath.Join(layout, "index.json"), &index); err != nil {
		return nil, err
	}
	if len(index.Manifests) != 1 {
		return nil, fmt.Errorf("the layout holds %d manifests, not one", len(index.Manifests))
	}
	var manifest struct {
		Config descriptor   `json:"config"`
		Layers []descriptor `json:"layers"`
	}
	if err := readBlob(layout, index.Manifests[0].Digest, &manifest); err != nil {
		return nil, err
	}
	var config struct {
		RootFS struct {
			DiffIDs []string `json:"diff_ids"`
		} `json:"rootfs"`
	}
	if err := readBlob(layout, manifest.Config.Digest, &config); err != nil {
		return nil, err
	}
	if len(config.RootFS.DiffIDs) != len(manifest.Layers) {
		return nil, errors.New("the manifest's layers and the configuration's diff IDs do not correspond")
	}
	digests := layerDigests{}
	for i, diffID := range config.RootFS.DiffIDs {
		digests[diffID] = manifest.Layers[i].Digest
	}
	return digests, nil
}

func readBlob(layout, digest string, into any) error {
	algorithm, value, found := strings.Cut(digest, ":")
	plain := func(s string) bool {
		return s != "" && strings.IndexFunc(s, func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) }) < 0
	}
	// A digest becomes part of a path.
	if !found || !plain(algorithm) || !plain(value) {
		return fmt.Errorf("%q is not a digest", digest)
	}
	return readJSON(filepath.Join(layout, "blobs", algorithm, value), into)
}

func readJSON(path string, into any) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return json.Unmarshal(data, into)
}
