package main

import (
	"archive/tar"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const testBundleVersion = "v0.0.0-test"

func buildForTest(t *testing.T) *builtBundle {
	t.Helper()
	built, err := buildBundle(repoRoot, testBundleVersion)
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	return built
}

func retiredForTest(t *testing.T) map[string]bool {
	t.Helper()
	retired, err := readRetiredSet(filepath.Join(repoRoot, retiredPath))
	if err != nil {
		t.Fatal(err)
	}
	if len(retired) == 0 {
		t.Fatalf("%s lists no retired id", retiredPath)
	}
	return retired
}

// corpusFiles reads the signature files the way the builder does.
func corpusFiles(t *testing.T) []bundleFile {
	t.Helper()
	sigs, errs := loadSignatures(repoRoot)
	if len(errs) > 0 {
		t.Fatal(errs)
	}
	var files []bundleFile
	for _, s := range sigs {
		data, err := os.ReadFile(filepath.Join(repoRoot, filepath.FromSlash(s.path)))
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, bundleFile{id: s.sig.ID, path: s.path, data: data})
	}
	return files
}

// pack builds a pair without the builder's own verification, so a test can
// hand the verifier a bundle the builder would not write.
func pack(t *testing.T, schemaVersion string, files []bundleFile) (bundle, manifest []byte) {
	t.Helper()
	bundle, err := packBundle(files)
	if err != nil {
		t.Fatal(err)
	}
	return bundle, encodeManifest(manifestFor(testBundleVersion, schemaVersion, files, bundle))
}

// mustRefuse fails the test unless the pair is refused for a reason that
// contains want.
func mustRefuse(t *testing.T, bundle, manifest []byte, retired map[string]bool, want string) {
	t.Helper()
	_, err := verifyBundle(bundle, manifest, retired)
	if err == nil {
		t.Fatalf("the pair was accepted; it must be refused (%s)", want)
	}
	if !strings.Contains(err.Error(), want) {
		t.Fatalf("refused, but not for the expected reason %q: %v", want, err)
	}
}

// Building twice gives the same two files, byte for byte.
func TestBundleBuildIsReproducible(t *testing.T) {
	first := buildForTest(t)
	second := buildForTest(t)
	if !bytes.Equal(first.bundle, second.bundle) {
		t.Error("two builds of the same tree gave different bundles")
	}
	if !bytes.Equal(first.manifest, second.manifest) {
		t.Error("two builds of the same tree gave different manifests")
	}
	if first.bundleName != second.bundleName || first.manifestName != second.manifestName {
		t.Errorf("two builds named their files differently: %s, %s and %s, %s", first.bundleName, first.manifestName, second.bundleName, second.manifestName)
	}

	// Two builds in the same second would agree on a modification time
	// taken from the clock, so the headers are read as well: nothing in
	// them comes from the clock, the user or the file system.
	tr := tar.NewReader(bytes.NewReader(first.bundle))
	members := 0
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		members++
		if !hdr.ModTime.Equal(time.Unix(0, 0)) {
			t.Errorf("%s: modification time %s, want the epoch", hdr.Name, hdr.ModTime.UTC())
		}
		if hdr.Typeflag != tar.TypeReg || hdr.Mode != 0o644 || hdr.Uid != 0 || hdr.Gid != 0 || hdr.Uname != "" || hdr.Gname != "" {
			t.Errorf("%s: type %q mode %o owner %d:%d %q:%q, want a regular file, 644, 0:0 and no names", hdr.Name, hdr.Typeflag, hdr.Mode, hdr.Uid, hdr.Gid, hdr.Uname, hdr.Gname)
		}
	}
	if members == 0 {
		t.Error("the bundle has no members")
	}
}

// A second checkout of the same commit has other modification times and may
// have other permissions. Neither reaches the bundle or the manifest.
func TestBundleBuildIgnoresCheckoutMetadata(t *testing.T) {
	want := buildForTest(t)

	root := t.TempDir()
	stamp := time.Date(2001, 2, 3, 4, 5, 6, 0, time.UTC)
	copyFile := func(rel string) {
		b, err := os.ReadFile(filepath.Join(repoRoot, filepath.FromSlash(rel)))
		if err != nil {
			t.Fatal(err)
		}
		dst := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(dst, b, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(dst, stamp, stamp); err != nil {
			t.Fatal(err)
		}
	}
	copyFile(retiredPath)
	for _, f := range corpusFiles(t) {
		copyFile(f.path)
	}

	got, err := buildBundle(root, testBundleVersion)
	if err != nil {
		t.Fatalf("build from the copy: %v", err)
	}
	if !bytes.Equal(got.bundle, want.bundle) {
		t.Error("a copy with other modification times and permissions gave a different bundle")
	}
	if !bytes.Equal(got.manifest, want.manifest) {
		t.Error("a copy with other modification times and permissions gave a different manifest")
	}
}

// The manifest names the bundle's version, the schema version, the count of
// signatures, the digest of the bundle and the digest of every signature
// file, and the bundle holds those files byte for byte.
func TestBundleManifestDescribesTheBundle(t *testing.T) {
	built := buildForTest(t)
	m, err := decodeManifest(built.manifest)
	if err != nil {
		t.Fatal(err)
	}
	files := corpusFiles(t)

	if m.ManifestVersion != bundleManifestVersion {
		t.Errorf("manifestVersion %d, want %d", m.ManifestVersion, bundleManifestVersion)
	}
	if m.BundleVersion != testBundleVersion {
		t.Errorf("bundleVersion %q, want %q", m.BundleVersion, testBundleVersion)
	}
	if m.SchemaVersion != "0.2" {
		t.Errorf("schemaVersion %q, want 0.2, the version of %s", m.SchemaVersion, schemaPath)
	}
	if m.SignatureCount != len(files) || len(m.Signatures) != len(files) {
		t.Fatalf("signatureCount %d with %d entries, want %d, the signature files under %s", m.SignatureCount, len(m.Signatures), len(files), signaturesDir)
	}
	if !strings.Contains(built.bundleName, testBundleVersion) || !strings.Contains(built.manifestName, testBundleVersion) {
		t.Errorf("file names %q and %q do not carry the version %q", built.bundleName, built.manifestName, testBundleVersion)
	}
	if m.Bundle.File != built.bundleName {
		t.Errorf("bundle.file %q, want %q", m.Bundle.File, built.bundleName)
	}
	if m.Bundle.Size != int64(len(built.bundle)) || m.Bundle.SHA256 != sha256Hex(built.bundle) {
		t.Errorf("bundle size or sha256 in the manifest is not that of the bundle")
	}
	for i, f := range files {
		e := m.Signatures[i]
		if e.ID != f.id || e.Path != f.path {
			t.Errorf("entry %d is %s at %s, want %s at %s", i, e.ID, e.Path, f.id, f.path)
		}
		if e.Size != int64(len(f.data)) || e.SHA256 != sha256Hex(f.data) {
			t.Errorf("%s: size or sha256 in the manifest is not that of the file", f.path)
		}
	}

	// The archive, read without the verifier.
	tr := tar.NewReader(bytes.NewReader(built.bundle))
	for _, f := range files {
		hdr, err := tr.Next()
		if err != nil {
			t.Fatalf("bundle ends before %s: %v", f.path, err)
		}
		data, err := io.ReadAll(tr)
		if err != nil {
			t.Fatal(err)
		}
		if hdr.Name != f.path || !bytes.Equal(data, f.data) {
			t.Errorf("bundle member %q is not %s byte for byte", hdr.Name, f.path)
		}
	}
	if _, err := tr.Next(); err != io.EOF {
		t.Errorf("bundle holds more than the signature files: %v", err)
	}
}

// The verifier accepts the pair the builder wrote.
func TestVerifyAcceptsTheBuiltPair(t *testing.T) {
	built := buildForTest(t)
	m, err := verifyBundle(built.bundle, built.manifest, retiredForTest(t))
	if err != nil {
		t.Fatalf("the built pair was refused: %v", err)
	}
	if m.BundleVersion != testBundleVersion || m.SignatureCount != len(corpusFiles(t)) {
		t.Errorf("verified manifest names version %q and %d signatures", m.BundleVersion, m.SignatureCount)
	}
}

// One changed byte anywhere in the bundle is refused: in a header, in a
// file, in the padding or in the end marker.
func TestVerifyRefusesBundleWithOneByteChanged(t *testing.T) {
	built := buildForTest(t)
	retired := retiredForTest(t)
	offsets := []int{0, 1, 511, 512, len(built.bundle) - 1}
	for i := 0; i < 97; i++ {
		offsets = append(offsets, i*len(built.bundle)/97)
	}
	for _, off := range offsets {
		changed := append([]byte{}, built.bundle...)
		changed[off] ^= 0x01
		if _, err := verifyBundle(changed, built.manifest, retired); err == nil {
			t.Fatalf("a bundle with the byte at offset %d changed was accepted", off)
		}
	}
	mustRefuse(t, append(append([]byte{}, built.bundle...), 0), built.manifest, retired, "bytes, the manifest says")
	mustRefuse(t, built.bundle[:len(built.bundle)-1], built.manifest, retired, "bytes, the manifest says")
}

// A changed byte inside one signature file is refused by that file's
// digest too, when the bundle's digest in the manifest is brought into line
// with the changed bundle.
func TestVerifyRefusesChangedFileBehindAMatchingBundleDigest(t *testing.T) {
	files := corpusFiles(t)
	_, manifest := pack(t, "0.2", files)
	m, err := decodeManifest(manifest)
	if err != nil {
		t.Fatal(err)
	}

	target := len(files) / 2
	changed := append([]bundleFile{}, files...)
	data := append([]byte{}, files[target].data...)
	data[len(data)-2] ^= 0x01
	changed[target].data = data
	bundle, err := packBundle(changed)
	if err != nil {
		t.Fatal(err)
	}
	m.Bundle.SHA256 = sha256Hex(bundle)
	mustRefuse(t, bundle, encodeManifest(m), retiredForTest(t), "sha256 of "+files[target].path)
}

// flipHex changes one hex digit of a digest.
func flipHex(digest string) string {
	last := digest[len(digest)-1]
	repl := byte('0')
	if last == '0' {
		repl = '1'
	}
	return digest[:len(digest)-1] + string(repl)
}

// One changed digest in the manifest is refused: the bundle's, or that of
// any one signature file.
func TestVerifyRefusesManifestWithOneDigestChanged(t *testing.T) {
	built := buildForTest(t)
	retired := retiredForTest(t)

	m := built.parsed
	m.Bundle.SHA256 = flipHex(m.Bundle.SHA256)
	mustRefuse(t, built.bundle, encodeManifest(m), retired, "bundle sha256 is")

	for i := range built.parsed.Signatures {
		m := built.parsed
		m.Signatures = append([]manifestSignature{}, built.parsed.Signatures...)
		m.Signatures[i].SHA256 = flipHex(m.Signatures[i].SHA256)
		changed := encodeManifest(m)
		if len(changed) != len(built.manifest) {
			t.Fatalf("the changed manifest is not the built one with one character replaced")
		}
		mustRefuse(t, built.bundle, changed, retired, "sha256 of "+m.Signatures[i].Path)
	}
}

// A manifest that disagrees with the bundle in another way is refused too:
// a wrong count, a missing or an added entry, a layout the verifier does
// not read, an unknown key.
func TestVerifyRefusesInconsistentManifest(t *testing.T) {
	built := buildForTest(t)
	retired := retiredForTest(t)
	with := func(change func(m *bundleManifest)) []byte {
		m := built.parsed
		m.Signatures = append([]manifestSignature{}, built.parsed.Signatures...)
		change(&m)
		return encodeManifest(m)
	}

	mustRefuse(t, built.bundle, with(func(m *bundleManifest) { m.SignatureCount++ }), retired, "signatureCount")
	mustRefuse(t, built.bundle, with(func(m *bundleManifest) {
		m.Signatures = m.Signatures[:len(m.Signatures)-1]
		m.SignatureCount--
	}), retired, "not listed in the manifest")
	mustRefuse(t, built.bundle, with(func(m *bundleManifest) {
		m.Signatures = m.Signatures[1:]
		m.SignatureCount--
	}), retired, "where the manifest lists")
	mustRefuse(t, built.bundle, with(func(m *bundleManifest) { m.ManifestVersion++ }), retired, "manifestVersion")
	mustRefuse(t, built.bundle, with(func(m *bundleManifest) { m.BundleVersion = "../" + m.BundleVersion }), retired, "bundleVersion")
	mustRefuse(t, built.bundle, with(func(m *bundleManifest) { m.Bundle.File = "../" + m.Bundle.File }), retired, "bundle.file")

	unknownKey := bytes.Replace(built.manifest, []byte(`"manifestVersion"`), []byte(`"comment": "", "manifestVersion"`), 1)
	mustRefuse(t, built.bundle, unknownKey, retired, "unknown field")
	mustRefuse(t, built.bundle, append(append([]byte{}, built.manifest...), '{', '}'), retired, "after the manifest document")
	mustRefuse(t, built.bundle, nil, retired, "manifest:")

	// A manifest that lists a file the bundle lacks.
	files := corpusFiles(t)
	bundle, err := packBundle(files[:len(files)-1])
	if err != nil {
		t.Fatal(err)
	}
	m := manifestFor(testBundleVersion, "0.2", files, bundle)
	mustRefuse(t, bundle, encodeManifest(m), retired, "bundle ends before")
}

// A bundle of a schema version the verifier does not know is refused, with
// every digest in order: when the manifest names the unknown version, and
// when the manifest names a known one and a signature inside does not.
func TestVerifyRefusesUnknownSchemaVersion(t *testing.T) {
	retired := retiredForTest(t)
	const unknown = "0.3"
	if contains(knownSchemaVersions, unknown) {
		t.Fatalf("schema version %s is known to the verifier; pick another for this test", unknown)
	}
	restamp := func(f bundleFile) bundleFile {
		old := []byte(`schema_version: "0.2"`)
		if !bytes.Contains(f.data, old) {
			t.Fatalf("%s does not carry %s", f.path, old)
		}
		f.data = bytes.Replace(f.data, old, []byte(`schema_version: "`+unknown+`"`), 1)
		return f
	}

	var all []bundleFile
	for _, f := range corpusFiles(t) {
		all = append(all, restamp(f))
	}
	bundle, manifest := pack(t, unknown, all)
	mustRefuse(t, bundle, manifest, retired, `schema version "0.3" is not known`)

	// The same bundle under a manifest that claims a known version.
	bundle, manifest = pack(t, "0.2", all)
	mustRefuse(t, bundle, manifest, retired, `has schema version "0.3"`)

	// One signature of the unknown version among the others.
	one := corpusFiles(t)
	one[len(one)-1] = restamp(one[len(one)-1])
	bundle, manifest = pack(t, "0.2", one)
	mustRefuse(t, bundle, manifest, retired, `has schema version "0.3"`)
}

// A bundle that contains an id listed in retired-ids.yaml is refused, with
// every digest in order.
func TestVerifyRefusesRetiredID(t *testing.T) {
	built := buildForTest(t)
	retired := retiredForTest(t)

	// A seed id from the committed list, packed beside the corpus.
	const seed = "AIIS-0001"
	if !retired[seed] {
		t.Fatalf("%s is not in %s; pick another retired id for this test", seed, retiredPath)
	}
	files := append(corpusFiles(t), bundleFile{
		id:   seed,
		path: signaturesDir + "/seed/" + seed + ".yaml",
		data: []byte("schema_version: \"0.2\"\nid: " + seed + "\n"),
	})
	bundle, manifest := pack(t, "0.2", files)
	mustRefuse(t, bundle, manifest, retired, seed+" is a retired id")

	// The retired id inside a file the manifest lists under a live id.
	hidden := corpusFiles(t)
	last := &hidden[len(hidden)-1]
	if !bytes.Contains(last.data, []byte("id: "+last.id+"\n")) {
		t.Fatalf("%s does not carry its id on a line of its own", last.path)
	}
	last.data = bytes.Replace(last.data, []byte("id: "+last.id+"\n"), []byte("id: "+seed+"\n"), 1)
	bundle, manifest = pack(t, "0.2", hidden)
	mustRefuse(t, bundle, manifest, retired, "carries the retired id "+seed)

	// A tool whose retired list is newer than the bundle: an id that was
	// live when the bundle was built has been retired since.
	since := map[string]bool{}
	for id := range retired {
		since[id] = true
	}
	gone := built.parsed.Signatures[0].ID
	since[gone] = true
	mustRefuse(t, built.bundle, built.manifest, since, gone+" is a retired id")
}

// The two commands, on files: the build writes a bundle and a manifest
// named for the version, a second build writes the same bytes, the verify
// command exits 0 on the pair and 1 on each of the four refusals, and reads
// its retired id list from the path it is given.
func TestBundleCommands(t *testing.T) {
	if testing.Short() {
		t.Skip("runs the validator twice")
	}
	dirA, dirB := t.TempDir(), t.TempDir()
	var out, errOut bytes.Buffer
	for _, dir := range []string{dirA, dirB} {
		if code := runBundle(repoRoot, dir, testBundleVersion, &out, &errOut); code != 0 {
			t.Fatalf("build exit %d:\n%s%s", code, out.String(), errOut.String())
		}
	}
	bundleName, manifestName := bundleFileName(testBundleVersion), manifestFileName(testBundleVersion)
	read := func(dir, name string) []byte {
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	for _, dir := range []string{dirA, dirB} {
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		if len(entries) != 2 {
			t.Fatalf("the build wrote %d files, want the bundle and the manifest", len(entries))
		}
	}
	bundle, manifest := read(dirA, bundleName), read(dirA, manifestName)
	if !bytes.Equal(bundle, read(dirB, bundleName)) || !bytes.Equal(manifest, read(dirB, manifestName)) {
		t.Fatal("two runs of the build command wrote different files")
	}
	for _, want := range []string{"wrote " + filepath.Join(dirA, bundleName), "wrote " + filepath.Join(dirA, manifestName)} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("the build did not print %q:\n%s", want, out.String())
		}
	}

	retiredList := filepath.Join(repoRoot, retiredPath)
	verify := func(bundlePath, manifestPath, retiredList string) (int, string) {
		var out bytes.Buffer
		code := runVerifyBundle(bundlePath, manifestPath, retiredList, &out)
		return code, out.String()
	}
	bundlePath, manifestPath := filepath.Join(dirA, bundleName), filepath.Join(dirA, manifestName)
	code, text := verify(bundlePath, manifestPath, retiredList)
	if code != 0 || !strings.HasPrefix(text, "ok   bundle "+testBundleVersion+": ") {
		t.Fatalf("verify exit %d on the built pair:\n%s", code, text)
	}

	scratch := t.TempDir()
	write := func(name string, b []byte) string {
		p := filepath.Join(scratch, name)
		if err := os.WriteFile(p, b, 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	refused := func(name string, code int, text string) {
		t.Helper()
		if code != 1 || !strings.HasPrefix(text, "REFUSED ") {
			t.Errorf("%s: verify exit %d, want 1 and a REFUSED line:\n%s", name, code, text)
		}
	}

	changedBundle := append([]byte{}, bundle...)
	changedBundle[len(changedBundle)/2] ^= 0x01
	code, text = verify(write("changed.tar", changedBundle), manifestPath, retiredList)
	refused("one byte of the bundle changed", code, text)

	parsed, err := decodeManifest(manifest)
	if err != nil {
		t.Fatal(err)
	}
	parsed.Signatures[0].SHA256 = flipHex(parsed.Signatures[0].SHA256)
	code, text = verify(bundlePath, write("changed.manifest.json", encodeManifest(parsed)), retiredList)
	refused("one digest of the manifest changed", code, text)

	var restamped []bundleFile
	for _, f := range corpusFiles(t) {
		f.data = bytes.Replace(f.data, []byte(`schema_version: "0.2"`), []byte(`schema_version: "9.9"`), 1)
		restamped = append(restamped, f)
	}
	b, m := pack(t, "9.9", restamped)
	code, text = verify(write("unknown-schema.tar", b), write("unknown-schema.manifest.json", m), retiredList)
	refused("unknown schema version", code, text)
	if !strings.Contains(text, "schema version") {
		t.Errorf("the refusal does not name the schema version:\n%s", text)
	}

	live := parsed.Signatures[0].ID
	list := write("retired-ids.yaml", []byte("- id: "+live+"\n  disposition: retired\n  retired_at: '2026-12-24'\n  retired_in: test\n  reason: test\n"))
	code, text = verify(bundlePath, manifestPath, list)
	refused("an id in the retired list", code, text)
	if !strings.Contains(text, live+" is a retired id") {
		t.Errorf("the refusal does not name the retired id:\n%s", text)
	}

	// No retired list, no manifest or no bundle: refused, never accepted.
	code, text = verify(bundlePath, manifestPath, filepath.Join(scratch, "absent.yaml"))
	refused("no retired id list", code, text)
	code, text = verify(bundlePath, filepath.Join(scratch, "absent.json"), retiredList)
	refused("no manifest", code, text)
	code, text = verify(filepath.Join(scratch, "absent.tar"), manifestPath, retiredList)
	refused("no bundle", code, text)
}

// The build command writes nothing when the corpus fails the validator.
func TestBundleCommandRefusesFailingCorpus(t *testing.T) {
	root := t.TempDir() // no signatures: check 1 fails
	dir := filepath.Join(t.TempDir(), "dist")
	var out, errOut bytes.Buffer
	if code := runBundle(root, dir, testBundleVersion, &out, &errOut); code != 1 {
		t.Fatalf("build exit %d on an empty root, want 1:\n%s%s", code, out.String(), errOut.String())
	}
	if !strings.Contains(errOut.String(), "nothing was written") {
		t.Errorf("the build did not say that nothing was written:\n%s", errOut.String())
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Errorf("the build created %s for a corpus that fails the validator", dir)
	}
}

// docs/bundle.md describes the two files and the verify command. The page
// must name the file names the builder uses, every key the manifest
// carries, every schema version the verifier knows and the two line
// prefixes the verify command prints, and it must say what a tool does with
// a bundle it cannot verify and that the manifest is not signed.
func TestBundleDocMatchesTheCode(t *testing.T) {
	b, err := os.ReadFile(filepath.Join(repoRoot, "docs", "bundle.md"))
	if err != nil {
		t.Fatal(err)
	}
	doc := string(b)
	built := buildForTest(t)

	var manifest any
	if err := json.Unmarshal(built.manifest, &manifest); err != nil {
		t.Fatal(err)
	}
	keys := map[string]bool{}
	var walk func(node any)
	walk = func(node any) {
		switch v := node.(type) {
		case map[string]any:
			for k, child := range v {
				keys[k] = true
				walk(child)
			}
		case []any:
			for _, child := range v {
				walk(child)
			}
		}
	}
	walk(manifest)
	if len(keys) < 6 {
		t.Fatalf("the manifest has %d keys; the walk is broken", len(keys))
	}
	for k := range keys {
		if !strings.Contains(doc, "`"+k+"`") {
			t.Errorf("docs/bundle.md does not name the manifest key `%s`", k)
		}
	}
	for _, v := range knownSchemaVersions {
		if !strings.Contains(doc, "`"+v+"`") {
			t.Errorf("docs/bundle.md does not name schema version `%s`, which the verifier knows", v)
		}
	}
	for _, want := range []string{
		"`" + bundleFileName("<version>") + "`",
		"`" + manifestFileName("<version>") + "`",
		"`manifestVersion` | `" + fmt.Sprint(bundleManifestVersion) + "`",
		"go run -mod=vendor . -bundle ../../dist\n",
		"go run -mod=vendor . -verify-bundle <bundle> -manifest <manifest>\n",
		"`-bundle-version <version>`",
		"`-retired`",
		"`ok   bundle`",
		"`REFUSED`",
		"A tool that cannot verify a bundle keeps the set it already has.",
		"The manifest is not signed.",
	} {
		if !strings.Contains(doc, want) {
			t.Errorf("docs/bundle.md does not say %q", want)
		}
	}

	// The page's digest example names a file the manifest lists.
	const example = "shasum -a 256 "
	i := strings.Index(doc, example)
	if i < 0 {
		t.Fatalf("docs/bundle.md has no %q example", example)
	}
	path := doc[i+len(example):]
	path = path[:strings.IndexAny(path, "` \n")]
	listed := false
	for _, s := range built.parsed.Signatures {
		listed = listed || s.Path == path
	}
	if !listed {
		t.Errorf("docs/bundle.md computes the digest of %q, which the manifest does not list", path)
	}
}
