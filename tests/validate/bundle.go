// The bundle: every signature file of one commit in a single archive, with a
// manifest a tool checks before it uses the archive (docs/bundle.md).
//
//	go run -mod=vendor . -bundle ../../dist
//	go run -mod=vendor . -verify-bundle <bundle> -manifest <manifest>
//
// The bundle is an uncompressed tar archive that holds the signature files
// byte for byte under their repository paths, sorted by path, with every
// header field that varies between checkouts (owner, mode, modification
// time) fixed. Nothing in either file comes from the clock or the machine,
// so a commit and a version give the same two files wherever they are built.
//
// The manifest is not signed. A signature over it, and the key that makes
// one, are a later step; until then the manifest is as trustworthy as the
// channel it arrived on.
package main

import (
	"archive/tar"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

const (
	// bundleManifestVersion is the manifest layout this file writes and
	// reads. A manifest with another value is refused.
	bundleManifestVersion = 1

	bundleFilePrefix   = "aiis-signatures-"
	bundleFileSuffix   = ".tar"
	manifestFileSuffix = ".manifest.json"

	// Upper bounds on what the verifier reads into memory. The corpus is
	// well under a megabyte; a file past these is not a bundle of it.
	maxBundleBytes   = 64 << 20
	maxManifestBytes = 4 << 20
)

// knownSchemaVersions are the signature schema versions the verifier can
// read. A bundle of any other version is refused, whatever its digests say.
var knownSchemaVersions = []string{"0.2"}

var (
	// A bundle version becomes part of two file names, so it carries no
	// path separator and does not start with a dot or a dash.
	bundleVersionGrammar = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	sha256Grammar        = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// bundleManifest is the manifest file. Digests are SHA-256, lowercase hex.
type bundleManifest struct {
	ManifestVersion int                 `json:"manifestVersion"`
	BundleVersion   string              `json:"bundleVersion"`
	SchemaVersion   string              `json:"schemaVersion"`
	SignatureCount  int                 `json:"signatureCount"`
	Bundle          manifestBundle      `json:"bundle"`
	Signatures      []manifestSignature `json:"signatures"`
}

// manifestBundle describes the bundle file as a whole.
type manifestBundle struct {
	File   string `json:"file"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

// manifestSignature describes one signature file inside the bundle. SHA256
// is the digest of the file as it is in the repository, so `shasum -a 256`
// on the file gives the same value.
type manifestSignature struct {
	ID     string `json:"id"`
	Path   string `json:"path"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

// bundleFile is one signature file on its way into a bundle.
type bundleFile struct {
	id   string
	path string // repository relative, slash separated
	data []byte
}

// builtBundle is the pair a build produces.
type builtBundle struct {
	bundleName   string
	bundle       []byte
	manifestName string
	manifest     []byte
	parsed       bundleManifest
}

func bundleFileName(version string) string   { return bundleFilePrefix + version + bundleFileSuffix }
func manifestFileName(version string) string { return bundleFilePrefix + version + manifestFileSuffix }

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// signatureHead is what the bundle code reads of a signature file.
type signatureHead struct {
	SchemaVersion string `yaml:"schema_version"`
	ID            string `yaml:"id"`
}

func readSignatureHead(b []byte) (signatureHead, error) {
	var h signatureHead
	if err := yaml.Unmarshal(b, &h); err != nil {
		return h, fmt.Errorf("yaml: %w", err)
	}
	return h, nil
}

// signaturePathFor is where a signature with this id lives: the directory
// is the family token lowercased, the file name the id (check 3).
func signaturePathFor(id string) (string, bool) {
	m := idGrammar.FindStringSubmatch(id)
	if m == nil {
		return "", false
	}
	return signaturesDir + "/" + strings.ToLower(m[1]) + "/" + id + ".yaml", true
}

// packBundle writes the files into a tar archive in the order given. Every
// header field other than the name and the size is a constant.
func packBundle(files []bundleFile) ([]byte, error) {
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, f := range files {
		hdr := &tar.Header{
			Typeflag: tar.TypeReg,
			Name:     f.path,
			Size:     int64(len(f.data)),
			Mode:     0o644,
			ModTime:  time.Unix(0, 0),
			Format:   tar.FormatUSTAR,
		}
		if err := tw.WriteHeader(hdr); err != nil {
			return nil, fmt.Errorf("%s: %w", f.path, err)
		}
		if _, err := tw.Write(f.data); err != nil {
			return nil, fmt.Errorf("%s: %w", f.path, err)
		}
	}
	if err := tw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// manifestFor describes a packed bundle and the files that went into it.
func manifestFor(version, schemaVersion string, files []bundleFile, bundle []byte) bundleManifest {
	m := bundleManifest{
		ManifestVersion: bundleManifestVersion,
		BundleVersion:   version,
		SchemaVersion:   schemaVersion,
		SignatureCount:  len(files),
		Bundle: manifestBundle{
			File:   bundleFileName(version),
			Size:   int64(len(bundle)),
			SHA256: sha256Hex(bundle),
		},
		Signatures: []manifestSignature{},
	}
	for _, f := range files {
		m.Signatures = append(m.Signatures, manifestSignature{
			ID:     f.id,
			Path:   f.path,
			Size:   int64(len(f.data)),
			SHA256: sha256Hex(f.data),
		})
	}
	return m
}

// encodeManifest renders a manifest: two space indent, fields in struct
// order, one trailing newline.
func encodeManifest(m bundleManifest) []byte {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	_ = enc.Encode(m)
	return buf.Bytes()
}

// decodeManifest reads a manifest strictly: an unknown key, or anything
// after the document, is an error.
func decodeManifest(b []byte) (bundleManifest, error) {
	var m bundleManifest
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&m); err != nil {
		return m, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return m, errors.New("data after the manifest document")
	}
	return m, nil
}

// buildBundle packs every signature file under root into a bundle of the
// given version and writes its manifest. It then verifies the pair against
// root's retired id list, so a pair it returns is one the verifier accepts.
// It does not run the validator's checks; runBundle does that first.
func buildBundle(root, version string) (*builtBundle, error) {
	if !bundleVersionGrammar.MatchString(version) {
		return nil, fmt.Errorf("bundle version %q does not match %s", version, bundleVersionGrammar)
	}
	sigs, loadErrs := loadSignatures(root)
	if len(loadErrs) > 0 {
		return nil, errors.New(strings.Join(loadErrs, "; "))
	}
	var files []bundleFile
	schemaVersion := ""
	for _, s := range sigs {
		// The bytes that are parsed here are the bytes that are packed and
		// digested, whatever happened to the file since loadSignatures.
		data, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(s.path)))
		if err != nil {
			return nil, err
		}
		head, err := readSignatureHead(data)
		if err != nil {
			return nil, fmt.Errorf("%s: %v", s.path, err)
		}
		if len(files) == 0 {
			schemaVersion = head.SchemaVersion
		} else if head.SchemaVersion != schemaVersion {
			return nil, fmt.Errorf("%s: schema_version %q, but %s has %q; a bundle holds one schema version", s.path, head.SchemaVersion, files[0].path, schemaVersion)
		}
		files = append(files, bundleFile{id: head.ID, path: s.path, data: data})
	}
	sort.Slice(files, func(i, j int) bool { return files[i].path < files[j].path })

	bundle, err := packBundle(files)
	if err != nil {
		return nil, err
	}
	parsed := manifestFor(version, schemaVersion, files, bundle)
	built := &builtBundle{
		bundleName:   bundleFileName(version),
		bundle:       bundle,
		manifestName: manifestFileName(version),
		manifest:     encodeManifest(parsed),
		parsed:       parsed,
	}

	retired, err := readRetiredSet(filepath.Join(root, retiredPath))
	if err != nil {
		return nil, err
	}
	if _, err := verifyBundle(built.bundle, built.manifest, retired); err != nil {
		return nil, fmt.Errorf("the built bundle does not verify: %v", err)
	}
	return built, nil
}

// readRetiredSet reads a retired id list into a set.
func readRetiredSet(path string) (map[string]bool, error) {
	records, err := readRetired(path)
	if err != nil {
		return nil, err
	}
	set := map[string]bool{}
	for _, rec := range records {
		set[rec.ID] = true
	}
	return set, nil
}

// verifyBundle checks a bundle against a manifest and a retired id list. It
// reads nothing but its arguments. A nil error means: the manifest is one
// this code reads, its schema version is known, the bundle has the size and
// digest the manifest gives, the bundle holds exactly the files the manifest
// lists, each with the size and digest listed and the id and schema version
// listed inside it, and no id is retired. Any other outcome is a refusal,
// and the error says which rule refused.
//
// The archive is not opened until the bundle's digest has matched.
func verifyBundle(bundle, manifest []byte, retired map[string]bool) (*bundleManifest, error) {
	m, err := decodeManifest(manifest)
	if err != nil {
		return nil, fmt.Errorf("manifest: %v", err)
	}
	if m.ManifestVersion != bundleManifestVersion {
		return nil, fmt.Errorf("manifest: manifestVersion %d is not known to this verifier (it reads %d)", m.ManifestVersion, bundleManifestVersion)
	}
	if !contains(knownSchemaVersions, m.SchemaVersion) {
		return nil, fmt.Errorf("manifest: schema version %q is not known to this verifier (it reads %s)", m.SchemaVersion, strings.Join(knownSchemaVersions, ", "))
	}
	if !bundleVersionGrammar.MatchString(m.BundleVersion) {
		return nil, fmt.Errorf("manifest: bundleVersion %q does not match %s", m.BundleVersion, bundleVersionGrammar)
	}
	if want := bundleFileName(m.BundleVersion); m.Bundle.File != want {
		return nil, fmt.Errorf("manifest: bundle.file is %q, want %q for version %s", m.Bundle.File, want, m.BundleVersion)
	}
	if !sha256Grammar.MatchString(m.Bundle.SHA256) {
		return nil, fmt.Errorf("manifest: bundle.sha256 %q is not 64 lowercase hex characters", m.Bundle.SHA256)
	}

	// The manifest's own list, before the bundle is looked at.
	if m.SignatureCount != len(m.Signatures) {
		return nil, fmt.Errorf("manifest: signatureCount is %d but %d signatures are listed", m.SignatureCount, len(m.Signatures))
	}
	if len(m.Signatures) == 0 {
		return nil, errors.New("manifest: no signatures are listed")
	}
	seenID := map[string]bool{}
	for i, s := range m.Signatures {
		if retired[s.ID] {
			return nil, fmt.Errorf("manifest: %s is a retired id; a retired id is never in a bundle", s.ID)
		}
		want, ok := signaturePathFor(s.ID)
		if !ok {
			return nil, fmt.Errorf("manifest: id %q does not match the id grammar", s.ID)
		}
		if s.Path != want {
			return nil, fmt.Errorf("manifest: %s has path %q, want %q", s.ID, s.Path, want)
		}
		if seenID[s.ID] {
			return nil, fmt.Errorf("manifest: %s is listed twice", s.ID)
		}
		seenID[s.ID] = true
		if i > 0 && m.Signatures[i-1].Path >= s.Path {
			return nil, fmt.Errorf("manifest: %s is listed out of path order", s.Path)
		}
		if s.Size < 0 {
			return nil, fmt.Errorf("manifest: %s has a negative size", s.Path)
		}
		if !sha256Grammar.MatchString(s.SHA256) {
			return nil, fmt.Errorf("manifest: sha256 of %s, %q, is not 64 lowercase hex characters", s.Path, s.SHA256)
		}
	}

	// The bundle as a whole.
	if int64(len(bundle)) != m.Bundle.Size {
		return nil, fmt.Errorf("bundle is %d bytes, the manifest says %d", len(bundle), m.Bundle.Size)
	}
	if got := sha256Hex(bundle); got != m.Bundle.SHA256 {
		return nil, fmt.Errorf("bundle sha256 is %s, the manifest says %s", got, m.Bundle.SHA256)
	}

	// The bundle's members, one for each manifest entry, in the same order.
	tr := tar.NewReader(bytes.NewReader(bundle))
	for _, s := range m.Signatures {
		hdr, err := tr.Next()
		if err == io.EOF {
			return nil, fmt.Errorf("bundle ends before %s, which the manifest lists", s.Path)
		}
		if err != nil {
			return nil, fmt.Errorf("bundle: %v", err)
		}
		if hdr.Typeflag != tar.TypeReg {
			return nil, fmt.Errorf("bundle: member %q is not a regular file", hdr.Name)
		}
		if hdr.Name != s.Path {
			return nil, fmt.Errorf("bundle: member %q where the manifest lists %q", hdr.Name, s.Path)
		}
		if hdr.Size != s.Size {
			return nil, fmt.Errorf("bundle: %s is %d bytes, the manifest says %d", s.Path, hdr.Size, s.Size)
		}
		data, err := io.ReadAll(tr)
		if err != nil {
			return nil, fmt.Errorf("bundle: %s: %v", s.Path, err)
		}
		if got := sha256Hex(data); got != s.SHA256 {
			return nil, fmt.Errorf("bundle: sha256 of %s is %s, the manifest says %s", s.Path, got, s.SHA256)
		}
		head, err := readSignatureHead(data)
		if err != nil {
			return nil, fmt.Errorf("bundle: %s: %v", s.Path, err)
		}
		if retired[head.ID] {
			return nil, fmt.Errorf("bundle: %s carries the retired id %s; a retired id is never in a bundle", s.Path, head.ID)
		}
		if head.ID != s.ID {
			return nil, fmt.Errorf("bundle: %s carries id %q, the manifest says %q", s.Path, head.ID, s.ID)
		}
		if head.SchemaVersion != m.SchemaVersion {
			return nil, fmt.Errorf("bundle: %s has schema version %q, the manifest says %q", s.Path, head.SchemaVersion, m.SchemaVersion)
		}
	}
	if hdr, err := tr.Next(); err == nil {
		return nil, fmt.Errorf("bundle: member %q is not listed in the manifest", hdr.Name)
	} else if err != io.EOF {
		return nil, fmt.Errorf("bundle: %v", err)
	}
	return &m, nil
}

// bundleVersionFromGit names the bundle after the commit it is built from:
// `git describe --tags --always --long` of HEAD, so the nearest tag when one
// is reachable and the commit in either case. It refuses when a file that
// goes into the bundle, or the retired id list, differs from HEAD, because
// the version would then name a commit that does not hold those bytes.
func bundleVersionFromGit(root string) (string, error) {
	git := func(args ...string) (string, error) {
		cmd := exec.Command("git", append([]string{"-C", root}, args...)...)
		var stdout, stderr bytes.Buffer
		cmd.Stdout, cmd.Stderr = &stdout, &stderr
		if err := cmd.Run(); err != nil {
			return "", fmt.Errorf("git %s: %v: %s", strings.Join(args, " "), err, strings.TrimSpace(stderr.String()))
		}
		return strings.TrimRight(stdout.String(), "\n"), nil
	}
	status, err := git("status", "--porcelain", "--untracked-files=all", "--", signaturesDir, retiredPath)
	if err != nil {
		return "", err
	}
	if status != "" {
		return "", fmt.Errorf("these paths differ from HEAD, so no commit names what would be bundled:\n%s", status)
	}
	return git("describe", "--tags", "--always", "--long", "--abbrev=12", "HEAD")
}

// runBundle is the build command: it runs the validator's checks, builds
// the bundle and its manifest and writes both into outDir. It writes
// nothing when a check fails or the pair does not verify.
func runBundle(root, outDir, version string, out, errOut io.Writer) int {
	var checks bytes.Buffer
	if code := run(root, false, &checks); code != 0 {
		errOut.Write(checks.Bytes())
		fmt.Fprintln(errOut, "bundle: the corpus fails the validator; nothing was written")
		return 1
	}
	if version == "" {
		v, err := bundleVersionFromGit(root)
		if err != nil {
			fmt.Fprintf(errOut, "bundle: no version from git: %v\nbundle: pass -bundle-version to name the bundle yourself; nothing was written\n", err)
			return 1
		}
		version = v
	}
	built, err := buildBundle(root, version)
	if err != nil {
		fmt.Fprintf(errOut, "bundle: %v; nothing was written\n", err)
		return 1
	}
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		fmt.Fprintf(errOut, "bundle: %v\n", err)
		return 1
	}
	bundlePath := filepath.Join(outDir, built.bundleName)
	manifestPath := filepath.Join(outDir, built.manifestName)
	if err := os.WriteFile(bundlePath, built.bundle, 0o644); err != nil {
		fmt.Fprintf(errOut, "bundle: %v\n", err)
		return 1
	}
	if err := os.WriteFile(manifestPath, built.manifest, 0o644); err != nil {
		fmt.Fprintf(errOut, "bundle: %v\n", err)
		return 1
	}
	fmt.Fprintf(out, "wrote %s (%d signatures, schema %s, sha256 %s)\n", bundlePath, built.parsed.SignatureCount, built.parsed.SchemaVersion, built.parsed.Bundle.SHA256)
	fmt.Fprintf(out, "wrote %s\n", manifestPath)
	return 0
}

// runVerifyBundle is the verify command: it reads the bundle, the manifest
// and the retired id list from disk, and nothing else. It prints one ok
// line and returns 0, or one REFUSED line and returns 1.
func runVerifyBundle(bundlePath, manifestPath, retiredListPath string, out io.Writer) int {
	refuse := func(format string, args ...any) int {
		fmt.Fprintf(out, "REFUSED %s: %s\n", bundlePath, fmt.Sprintf(format, args...))
		return 1
	}
	bundle, err := readAtMost(bundlePath, maxBundleBytes)
	if err != nil {
		return refuse("%v", err)
	}
	manifest, err := readAtMost(manifestPath, maxManifestBytes)
	if err != nil {
		return refuse("%v", err)
	}
	retired, err := readRetiredSet(retiredListPath)
	if err != nil {
		return refuse("the retired id list cannot be read: %v", err)
	}
	m, err := verifyBundle(bundle, manifest, retired)
	if err != nil {
		return refuse("%v", err)
	}
	fmt.Fprintf(out, "ok   bundle %s: %d signatures, schema %s, sha256 %s\n", m.BundleVersion, m.SignatureCount, m.SchemaVersion, m.Bundle.SHA256)
	return 0
}

// readAtMost reads a file and fails when it is larger than limit.
func readAtMost(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, fmt.Errorf("%s is larger than %d bytes", path, limit)
	}
	return b, nil
}
