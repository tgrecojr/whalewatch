package snapshottest

import (
	"archive/tar"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/klauspost/compress/zstd"

	"github.com/tgrecojr/whalewatch/internal/snapshot"
)

// Entry is one entry of an archive.
type Entry struct {
	Name string
	Type byte // tar.TypeReg when zero
	Link string
	Data []byte
	Mode int64
}

// Archive packs entries as a tar archive compressed with zstd.
func Archive(entries []Entry) []byte { return ArchiveWith(entries, nil) }

// ArchiveWith packs entries as Archive does, with trailer after the end of the
// tar stream and inside the compressed one, and with the encoder's options.
func ArchiveWith(entries []Entry, trailer []byte, options ...zstd.EOption) []byte {
	raw := bytes.NewBuffer(Tar(entries, trailer))
	var out bytes.Buffer
	zw, err := zstd.NewWriter(&out, options...)
	if err != nil {
		panic(err)
	}
	if _, err := io.Copy(zw, raw); err != nil {
		panic(err)
	}
	if err := zw.Close(); err != nil {
		panic(err)
	}
	return out.Bytes()
}

// StoredFrame is data as one zstd frame of uncompressed blocks that declares a
// window of two to the power windowLog bytes, whatever the data needs: a frame
// as someone who writes the store could make it.
func StoredFrame(data []byte, windowLog int) []byte {
	out := []byte{0x28, 0xb5, 0x2f, 0xfd, 0x00, byte((windowLog - 10) * 8)}
	const block = 65536
	for {
		n, last := min(len(data), block), 0
		if n == len(data) {
			last = 1
		}
		header := n*8 + last
		out = append(out, byte(header), byte(header/256), byte(header/65536))
		out = append(out, data[:n]...)
		data = data[n:]
		if last == 1 {
			return out
		}
	}
}

// Tar is the tar stream of entries, with trailer after its end.
func Tar(entries []Entry, trailer []byte) []byte {
	var raw bytes.Buffer
	tw := tar.NewWriter(&raw)
	for _, e := range entries {
		typ := e.Type
		if typ == 0 {
			typ = tar.TypeReg
		}
		mode := e.Mode
		if mode == 0 {
			mode = 0o644
		}
		h := &tar.Header{Name: e.Name, Typeflag: typ, Linkname: e.Link, Mode: mode}
		if typ == tar.TypeReg {
			h.Size = int64(len(e.Data))
		}
		if err := tw.WriteHeader(h); err != nil {
			panic(err)
		}
		if typ == tar.TypeReg {
			if _, err := tw.Write(e.Data); err != nil {
				panic(err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		panic(err)
	}
	raw.Write(trailer)
	return raw.Bytes()
}

// Sum is the hexadecimal SHA-256 of data.
func Sum(data []byte) string {
	h := sha256.Sum256(data)
	return hex.EncodeToString(h[:])
}

// Unpack reads an archive as the updater makes it.
func Unpack(data []byte) (map[string][]byte, error) {
	zr, err := zstd.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	defer zr.Close()
	files := map[string][]byte{}
	tr := tar.NewReader(zr)
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return files, nil
		}
		if err != nil {
			return nil, err
		}
		b, err := io.ReadAll(tr)
		if err != nil {
			return nil, err
		}
		files[h.Name] = b
	}
}

// DatabaseOf describes a database of a manifest that an archive of regular files
// holds.
func DatabaseOf(name string, archive []byte, entries []Entry, built string, schema string) snapshot.Database {
	d := snapshot.Database{Name: name, SHA256: Sum(archive), Size: int64(len(archive)), Schema: schema}
	d.Built = mustTime(built)
	for _, e := range entries {
		if e.Type != 0 && e.Type != tar.TypeReg {
			continue
		}
		d.UnpackedSize += int64(len(e.Data))
		d.Files = append(d.Files, snapshot.File{Path: e.Name, Size: int64(len(e.Data)), SHA256: Sum(e.Data)})
	}
	return d
}

// BuildDatabase builds one database as the tool leaves it and packs it as the
// updater does, so that tests can put databases into forged snapshots. It returns
// the manifest's entry for the database, its archive, and its entries.
func BuildDatabase(t testing.TB, name string, grype GrypeOptions, trivy TrivyOptions, built time.Time) (snapshot.Database, []byte, []Entry) {
	t.Helper()
	dir := t.TempDir()
	var err error
	if name == snapshot.Grype {
		grype.Built = built
		err = WriteGrype(dir, grype)
	} else {
		trivy.Built = built
		err = WriteTrivy(dir, name, trivy)
	}
	if err != nil {
		t.Fatal(err)
	}
	var entries []Entry
	err = filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || d.Name() == "last_update_check" {
			return err
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(dir, path)
		entries = append(entries, Entry{Name: filepath.ToSlash(rel), Data: data})
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	archive := Archive(entries)
	schema := map[string]string{snapshot.Grype: "6.1.10", snapshot.Trivy: "2", snapshot.TrivyJava: "1"}[name]
	if name == snapshot.Grype && grype.Model != 0 {
		schema = fmt.Sprintf("%d.1.10", grype.Model)
	}
	if trivy.Version != 0 {
		schema = fmt.Sprint(trivy.Version)
	}
	d := DatabaseOf(name, archive, entries, built.UTC().Format(time.RFC3339), schema)
	return d, archive, entries
}
