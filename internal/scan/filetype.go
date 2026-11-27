package scan

import (
	"bytes"
	"net/http"
	"path/filepath"
	"regexp"
	"strings"
)

var magics = []struct {
	prefix string
	label  string
	exec   bool
}{
	{"\x7fELF", "elf", true},
	{"MZ", "pe", true},
	{"\xcf\xfa\xed\xfe", "macho", true},
	{"\xce\xfa\xed\xfe", "macho", true},
	{"\xca\xfe\xba\xbe", "macho-or-java", true},
	{"#!", "script", true},
	{"PK\x03\x04", "zip", false},
	{"%PDF-", "pdf", false},
	{"\x1f\x8b", "gzip", false},
	{"Rar!", "rar", false},
	{"7z\xbc\xaf\x27\x1c", "7z", false},
	{"\x89PNG", "png", false},
	{"\xff\xd8\xff", "jpeg", false},
	{"GIF8", "gif", false},
	{"{\\rtf", "rtf", false},
	{"\xd0\xcf\x11\xe0", "ole", false},
}

// DetectType classifies content by its first bytes, ignoring the name. It
// reports whether the content is an executable format.
func DetectType(head []byte) (label string, executable bool) {
	for _, m := range magics {
		if bytes.HasPrefix(head, []byte(m.prefix)) {
			return m.label, m.exec
		}
	}
	if len(head) == 0 {
		return "empty", false
	}
	ct := http.DetectContentType(head)
	if strings.HasPrefix(ct, "text/plain") {
		return "text", false
	}
	return ct, false
}

var execExt = map[string]bool{".exe": true, ".dll": true, ".scr": true, ".com": true, ".bat": true, ".cmd": true,
	".sh": true, ".ps1": true, ".vbs": true, ".js": true, ".jar": true, ".msi": true, ".bin": true, ".elf": true, ".py": true}

var extType = map[string]string{".png": "png", ".jpg": "jpeg", ".jpeg": "jpeg", ".gif": "gif", ".pdf": "pdf",
	".zip": "zip", ".gz": "gzip", ".txt": "text", ".rtf": "rtf", ".docx": "zip", ".xlsx": "zip", ".doc": "ole", ".xls": "ole"}

// Mismatch reports a name that claims one thing while the content is another:
// an executable with a document or image name, or a known type with the wrong
// name. Unknown extensions never mismatch.
func Mismatch(name, label string, executable bool) bool {
	ext := strings.ToLower(filepath.Ext(name))
	if executable && !execExt[ext] && ext != "" {
		return true
	}
	if want, ok := extType[ext]; ok && label != want && label != "empty" {
		return true
	}
	return false
}

var unsafeName = regexp.MustCompile(`[^A-Za-z0-9._-]`)

// SafeName reduces an uploaded name to a short display string. It is never
// used as a path.
func SafeName(name string) string {
	name = filepath.Base(strings.ReplaceAll(name, "\\", "/"))
	name = unsafeName.ReplaceAllString(name, "_")
	name = strings.TrimLeft(name, ".")
	if len(name) > 100 {
		name = name[:100]
	}
	if name == "" || name == "_" {
		return "upload"
	}
	return name
}
