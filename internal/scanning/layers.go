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
	MediaType string `json:"mediaType"`
	Digest    string `json:"digest"`
}

// imageLayer is one layer as the manifest and the configuration describe it.
type imageLayer struct {
	descriptor
	diffID string
}

// readImage lists the layers of an image held as an OCI layout, lowest first.
func readImage(layout string) ([]imageLayer, error) {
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
	layers := make([]imageLayer, len(manifest.Layers))
	for i, l := range manifest.Layers {
		layers[i] = imageLayer{descriptor: l, diffID: config.RootFS.DiffIDs[i]}
	}
	return layers, nil
}

// readLayers reads the layer digests of an image held as an OCI layout.
//
// @spec SCAN-XLAT-012
func readLayers(layout string) (layerDigests, error) {
	layers, err := readImage(layout)
	if err != nil {
		return nil, err
	}
	digests := layerDigests{}
	for _, l := range layers {
		digests[l.diffID] = l.Digest
	}
	return digests, nil
}

// blobPath is where a layout keeps a blob.
func blobPath(layout, digest string) (string, error) {
	algorithm, value, found := strings.Cut(digest, ":")
	plain := func(s string) bool {
		return s != "" && strings.IndexFunc(s, func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) }) < 0
	}
	// A digest becomes part of a path.
	if !found || !plain(algorithm) || !plain(value) {
		return "", fmt.Errorf("%q is not a digest", digest)
	}
	return filepath.Join(layout, "blobs", algorithm, value), nil
}

func readBlob(layout, digest string, into any) error {
	path, err := blobPath(layout, digest)
	if err != nil {
		return err
	}
	return readJSON(path, into)
}

func readJSON(path string, into any) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return json.Unmarshal(data, into)
}
