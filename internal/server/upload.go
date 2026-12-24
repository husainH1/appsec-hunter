package server

import (
	"archive/zip"
	"bytes"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/husainH1/appsec-hunter/internal/model"
)

const (
	maxUploadBytes          int64 = 150 << 20 // 150 MiB upload ceiling (supports large Android zips)
	maxSingleExtractedBytes int64 = 5 << 20   // 5 MiB per extracted config file
	maxTotalExtractedBytes  int64 = 25 << 20  // 25 MiB total extracted ceiling
	maxZipEntries                 = 50000
)

type uploadResponse struct {
	Result         model.ScanResult `json:"result"`
	UploadedName   string           `json:"uploaded_name"`
	ExtractedFiles int              `json:"extracted_files"`
	SkippedFiles   int              `json:"skipped_files"`
	BlockedEntries int              `json:"blocked_entries"`
}

func isScannableFile(name string) bool {
	base := strings.ToLower(filepath.Base(name))
	switch base {
	case "androidmanifest.xml", "network_security_config.xml", "build.gradle", "build.gradle.kts", ".env", ".gitignore", "info.plist":
		return true
	}
	for _, ext := range []string{".properties", ".kt", ".java", ".swift", ".m", ".entitlements"} {
		if strings.HasSuffix(base, ext) {
			return true
		}
	}
	return false
}

func isIgnoredPath(slashPath string) bool {
	lower := strings.ToLower(slashPath)
	parts := strings.Split(lower, "/")
	for _, p := range parts[:len(parts)-1] {
		switch p {
		case ".git", "build", ".gradle", "node_modules", ".idea":
			return true
		}
	}
	return false
}

func safeDestPath(rootDir, rawEntry string) (string, bool) {
	cleaned := strings.ReplaceAll(rawEntry, "\\", "/")
	if cleaned == "" || strings.HasPrefix(cleaned, "/") || strings.ContainsRune(cleaned, 0) {
		return "", false
	}
	// Reject Windows drive prefixes such as C:/foo
	if len(cleaned) >= 2 && cleaned[1] == ':' {
		return "", false
	}
	rel := filepath.Clean(filepath.FromSlash(cleaned))
	if rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) || filepath.IsAbs(rel) {
		return "", false
	}
	dest := filepath.Join(rootDir, rel)
	rootClean := filepath.Clean(rootDir) + string(os.PathSeparator)
	if !strings.HasPrefix(filepath.Clean(dest), rootClean) {
		return "", false
	}
	return dest, true
}

func extractScannableZip(r io.ReaderAt, size int64, tmpDir string) (extracted, skipped, blocked int, looksLikeAPK bool, err error) {
	zr, err := zip.NewReader(r, size)
	if err != nil {
		return 0, 0, 0, false, fmt.Errorf("invalid zip archive: %w", err)
	}
	if len(zr.File) > maxZipEntries {
		return 0, 0, 0, false, fmt.Errorf("zip contains too many entries (%d > %d)", len(zr.File), maxZipEntries)
	}

	var totalWritten int64
	hasDex := false
	hasBinaryManifest := false
	hasGradle := false

	for _, f := range zr.File {
		if f.FileInfo().IsDir() {
			continue
		}
		slashName := strings.ReplaceAll(f.Name, "\\", "/")
		lowerBase := strings.ToLower(filepath.Base(slashName))
		if lowerBase == "classes.dex" {
			hasDex = true
		}
		if lowerBase == "build.gradle" || lowerBase == "build.gradle.kts" {
			hasGradle = true
		}

		dest, ok := safeDestPath(tmpDir, f.Name)
		if !ok {
			blocked++
			continue
		}
		if isIgnoredPath(slashName) || !isScannableFile(slashName) {
			skipped++
			continue
		}

		rc, openErr := f.Open()
		if openErr != nil {
			skipped++
			continue
		}
		data, readErr := io.ReadAll(io.LimitReader(rc, maxSingleExtractedBytes+1))
		_ = rc.Close()
		if readErr != nil || int64(len(data)) > maxSingleExtractedBytes {
			skipped++
			continue
		}
		if totalWritten+int64(len(data)) > maxTotalExtractedBytes {
			return extracted, skipped, blocked, false, fmt.Errorf("extracted config files exceed %d MiB safety limit", maxTotalExtractedBytes>>20)
		}

		// Detect compiled binary AndroidManifest.xml (Android AXML magic bytes 0x03 0x00 0x08 0x00).
		if lowerBase == "androidmanifest.xml" && bytes.HasPrefix(data, []byte{0x03, 0x00, 0x08, 0x00}) {
			hasBinaryManifest = true
			skipped++
			continue
		}

		if mkErr := os.MkdirAll(filepath.Dir(dest), 0o700); mkErr != nil {
			return extracted, skipped, blocked, false, mkErr
		}
		if wErr := os.WriteFile(dest, data, 0o600); wErr != nil {
			return extracted, skipped, blocked, false, wErr
		}
		totalWritten += int64(len(data))
		extracted++
	}

	looksLikeAPK = (hasDex || hasBinaryManifest) && !hasGradle
	return extracted, skipped, blocked, looksLikeAPK, nil
}

func (s *Server) handleUpload(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxUploadBytes)
	if err := r.ParseMultipartForm(16 << 20); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": fmt.Sprintf("upload rejected (max %d MiB): %v", maxUploadBytes>>20, err)})
		return
	}
	if r.MultipartForm != nil {
		defer func() { _ = r.MultipartForm.RemoveAll() }()
	}

	files := r.MultipartForm.File["file"]
	if len(files) == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "missing multipart form field 'file'"})
		return
	}

	tmpDir, err := os.MkdirTemp("", "appsec-hunter-upload-*")
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to create temp workspace"})
		return
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()

	extracted, skipped, blocked := 0, 0, 0
	displayNames := make([]string, 0, len(files))

	for _, fh := range files {
		cleanName := filepath.Base(fh.Filename)
		displayNames = append(displayNames, cleanName)
		lower := strings.ToLower(cleanName)

		src, openErr := fh.Open()
		if openErr != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "could not read uploaded file"})
			return
		}

		if strings.HasSuffix(lower, ".zip") || strings.HasSuffix(lower, ".apk") {
			tmpZip, zErr := os.CreateTemp(tmpDir, "archive-*.bin")
			if zErr != nil {
				_ = src.Close()
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to buffer archive"})
				return
			}
			tmpZipPath := tmpZip.Name()
			n, copyErr := io.Copy(tmpZip, src)
			_ = src.Close()
			_ = tmpZip.Close()
			if copyErr != nil {
				_ = os.Remove(tmpZipPath)
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "failed to store uploaded archive"})
				return
			}
			zf, zOpenErr := os.Open(tmpZipPath)
			if zOpenErr != nil {
				_ = os.Remove(tmpZipPath)
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to reopen archive"})
				return
			}
			ex, sk, bl, looksAPK, extErr := extractScannableZip(zf, n, tmpDir)
			_ = zf.Close()
			_ = os.Remove(tmpZipPath)
			if extErr != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": extErr.Error()})
				return
			}
			extracted += ex
			skipped += sk
			blocked += bl
			if ex == 0 && looksAPK {
				writeJSON(w, http.StatusUnprocessableEntity, map[string]string{
					"error": "This archive appears to be a compiled APK (binary AndroidManifest.xml / classes.dex). AppSec Hunter scans mobile source code and configuration archives (AndroidManifest.xml, network_security_config.xml, build.gradle(.kts), *.kt, *.java, Info.plist, *.swift, *.m, *.properties, .env).",
				})
				return
			}
			continue
		}

		if !isScannableFile(cleanName) {
			_ = src.Close()
			skipped++
			continue
		}
		data, readErr := io.ReadAll(io.LimitReader(src, maxSingleExtractedBytes+1))
		_ = src.Close()
		if readErr != nil || int64(len(data)) > maxSingleExtractedBytes {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": fmt.Sprintf("file %q exceeds %d MiB limit", cleanName, maxSingleExtractedBytes>>20)})
			return
		}
		dest, ok := safeDestPath(tmpDir, cleanName)
		if !ok {
			blocked++
			continue
		}
		if wErr := os.WriteFile(dest, data, 0o600); wErr != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to stage uploaded file"})
			return
		}
		extracted++
	}

	if extracted == 0 {
		writeJSON(w, http.StatusUnprocessableEntity, map[string]string{
			"error": "No scannable Android or iOS source-config files found (expected AndroidManifest.xml, network_security_config.xml, build.gradle(.kts), *.kt, *.java, Info.plist, *.entitlements, *.swift, *.m, *.properties, .env, or .gitignore).",
		})
		return
	}

	label := "uploaded: " + strings.Join(displayNames, ", ")
	res, err := s.scanDir(r.Context(), tmpDir, label, nil)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, uploadResponse{
		Result:         res,
		UploadedName:   strings.Join(displayNames, ", "),
		ExtractedFiles: extracted,
		SkippedFiles:   skipped,
		BlockedEntries: blocked,
	})
}
