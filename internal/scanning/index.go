package scanning

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"slices"
	"strings"

	"github.com/klauspost/compress/zstd"
)

// fileIndex lists the files of an image's final filesystem.
type fileIndex struct{ root *node }

type nodeKind int

const (
	kindDirectory nodeKind = iota
	kindFile
	kindSymlink
	kindOther
)

type node struct {
	kind     nodeKind
	target   string // of a symbolic link
	children map[string]*node
	content  []byte // of a database kept to be checked
	isEmpty  bool   // a regular file known to hold nothing
}

func newDirectory() *node { return &node{kind: kindDirectory, children: map[string]*node{}} }

// maxLinks bounds the links followed for one path, so that a loop ends.
const maxLinks = 40

// resolve walks a path as a process inside the image would: links are followed,
// and nothing leads above the image's root. It also gives the path arrived at.
func (x fileIndex) resolve(name string) (*node, string, bool) {
	if x.root == nil {
		return nil, "", false
	}
	nodes, names := []*node{x.root}, []string{}
	rest := strings.Split(name, "/")
	for links := 0; len(rest) > 0; {
		part := rest[0]
		rest = rest[1:]
		switch part {
		case "", ".":
			continue
		case "..":
			if len(names) > 0 {
				nodes, names = nodes[:len(nodes)-1], names[:len(names)-1]
			}
			continue
		}
		child, ok := nodes[len(nodes)-1].children[part]
		if !ok {
			return nil, "", false
		}
		if child.kind == kindSymlink {
			if links++; links > maxLinks {
				return nil, "", false
			}
			if strings.HasPrefix(child.target, "/") {
				nodes, names = nodes[:1], names[:0]
			}
			rest = append(strings.Split(child.target, "/"), rest...)
			continue
		}
		nodes, names = append(nodes, child), append(names, part)
	}
	return nodes[len(nodes)-1], "/" + strings.Join(names, "/"), true
}

// isFile reports whether a path leads to a file, following links in the image.
//
// @spec SCAN-IDX-002
func (x fileIndex) isFile(name string) bool {
	n, _, ok := x.resolve(name)
	return ok && n.kind == kindFile
}

// names lists what a directory holds, following links to it.
func (x fileIndex) names(dir string) []string {
	n, _, ok := x.resolve(dir)
	if !ok {
		return nil
	}
	out := make([]string, 0, len(n.children))
	for name := range n.children {
		out = append(out, name)
	}
	slices.Sort(out)
	return out
}

// files lists the regular files, sorted.
func (x fileIndex) files() []string {
	var out []string
	var walk func(prefix string, n *node)
	walk = func(prefix string, n *node) {
		for name, child := range n.children {
			switch child.kind {
			case kindDirectory:
				walk(prefix+"/"+name, child)
			case kindFile:
				out = append(out, prefix+"/"+name)
			}
		}
	}
	if x.root != nil {
		walk("", x.root)
	}
	slices.Sort(out)
	return out
}

// directory returns the directory at a path, making it as unpacking a layer
// would: links to directories are followed, and anything else is replaced.
func (x fileIndex) directory(name string) *node {
	current, at := x.root, ""
	for _, part := range strings.Split(name, "/") {
		if part == "" {
			continue
		}
		at += "/" + part
		child, ok := current.children[part]
		if ok && child.kind == kindSymlink {
			if target, _, found := x.resolve(at); found && target.kind == kindDirectory {
				current = target
				continue
			}
		}
		if !ok || child.kind != kindDirectory {
			child = newDirectory()
			current.children[part] = child
		}
		current = child
	}
	return current
}

// change is one layer entry still to be applied.
type change struct {
	name string // clean and absolute
	node *node
}

// apply adds one layer over those below it. Its deletions refer to the lower
// layers only, so they are made first.
func (x fileIndex) apply(changes []change) {
	for _, c := range changes {
		dir, base := path.Split(c.name)
		switch {
		case base == ".wh..wh..opq":
			if n, _, ok := x.resolve(dir); ok && n.kind == kindDirectory {
				clear(n.children)
			}
		case strings.HasPrefix(base, ".wh."):
			if n, _, ok := x.resolve(dir); ok && n.kind == kindDirectory {
				delete(n.children, strings.TrimPrefix(base, ".wh."))
			}
		}
	}
	for _, c := range changes {
		dir, base := path.Split(c.name)
		if base == "" || strings.HasPrefix(base, ".wh.") {
			continue
		}
		parent := x.directory(dir)
		// A directory entry over a directory keeps what it holds.
		if old, ok := parent.children[base]; ok && old.kind == kindDirectory && c.node.kind == kindDirectory {
			continue
		}
		parent.children[base] = c.node
	}
}

// buildIndex reads the names in each layer of an image held as an OCI layout.
// File contents are passed over, except those of small rpm databases, which are
// kept in memory.
//
// @spec SCAN-IDX-001, SCAN-IDX-007, SCAN-CAT-005
func buildIndex(ctx context.Context, layout string) (fileIndex, error) {
	layers, _, err := readImage(layout)
	if err != nil {
		return fileIndex{}, err
	}
	index := fileIndex{root: newDirectory()}
	for i, l := range layers {
		changes, err := readChanges(ctx, layout, l.descriptor)
		if err != nil {
			return fileIndex{}, fmt.Errorf("layer %d: %w", i, err)
		}
		index.apply(changes)
	}
	return index, nil
}

// deadlineReader stops a long read, including one passing over a large file.
type deadlineReader struct {
	ctx context.Context
	r   io.Reader
}

func (d deadlineReader) Read(p []byte) (int, error) {
	if err := d.ctx.Err(); err != nil {
		return 0, err
	}
	return d.r.Read(p)
}

// decompress opens a layer according to its media type.
func decompress(mediaType string, r io.Reader) (io.ReadCloser, error) {
	switch {
	case strings.HasSuffix(mediaType, "tar+gzip"), strings.HasSuffix(mediaType, "tar.gzip"):
		return gzip.NewReader(r)
	case strings.HasSuffix(mediaType, "tar+zstd"):
		decoder, err := zstd.NewReader(r, zstd.WithDecoderConcurrency(1))
		if err != nil {
			return nil, err
		}
		return decoder.IOReadCloser(), nil
	case strings.HasSuffix(mediaType, ".tar"):
		return io.NopCloser(r), nil
	}
	return nil, fmt.Errorf("layers of type %q cannot be read", mediaType)
}

func readChanges(ctx context.Context, layout string, l descriptor) ([]change, error) {
	blob, err := blobPath(layout, l.Digest)
	if err != nil {
		return nil, err
	}
	file, err := os.Open(blob)
	if err != nil {
		return nil, err
	}
	defer func() { _ = file.Close() }()
	stream, err := decompress(l.MediaType, deadlineReader{ctx, file})
	if err != nil {
		return nil, err
	}
	defer func() { _ = stream.Close() }()

	var changes []change
	archive := tar.NewReader(deadlineReader{ctx, stream})
	for {
		header, err := archive.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
		n := &node{kind: kindOther}
		switch header.Typeflag {
		case tar.TypeReg, tar.TypeLink, tar.TypeGNUSparse:
			n.kind = kindFile
		case tar.TypeDir:
			n = newDirectory()
		case tar.TypeSymlink:
			n.kind, n.target = kindSymlink, header.Linkname
		}
		// Cleaning an absolute path leaves nothing that climbs above the root.
		name := path.Clean("/" + header.Name)
		if header.Typeflag == tar.TypeReg {
			n.isEmpty = header.Size == 0
			if keptForCheck(name, header.Size) {
				if n.content, err = io.ReadAll(archive); err != nil {
					return nil, err
				}
			}
		}
		changes = append(changes, change{name: name, node: n})
	}
	// Reading to the end checks what follows the archive, such as a checksum.
	if _, err := io.Copy(io.Discard, deadlineReader{ctx, stream}); err != nil {
		return nil, err
	}
	return changes, nil
}
