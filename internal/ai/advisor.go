package ai

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/husainH1/appsec-hunter/internal/model"
)

var (
	redactRe = regexp.MustCompile(`(?i)(api[_-]?key|secret|token|password)\s*[:=]\s*["']?[A-Za-z0-9_\-]{8,}["']?`)
	bearerRe = regexp.MustCompile(`(?i)(bearer\s+)[A-Za-z0-9_\-\.=]{12,}`)
)

// Config controls optional, privacy-first BYO / local AI remediation explanations.
type Config struct {
	Provider string `json:"provider"` // ollama, gemini, openai
	Model    string `json:"model"`
	Host     string `json:"host"`
}

// DefaultConfigFromEnv loads AI configuration strictly from environment variables (no hardcoded keys).
func DefaultConfigFromEnv() Config {
	provider := strings.ToLower(strings.TrimSpace(os.Getenv("APPSEC_HUNTER_AI_PROVIDER")))
	if provider == "" {
		provider = "ollama"
	}
	modelName := strings.TrimSpace(os.Getenv("APPSEC_HUNTER_AI_MODEL"))
	if modelName == "" {
		switch provider {
		case "gemini":
			modelName = "gemini-2.5-flash"
		case "openai":
			modelName = "gpt-4o-mini"
		default:
			modelName = "qwen2.5-coder:7b"
		}
	}
	host := strings.TrimSpace(os.Getenv("OLLAMA_HOST"))
	if host == "" {
		host = "http://127.0.0.1:11434"
	}
	return Config{Provider: provider, Model: modelName, Host: host}
}

// Explain generates a defensive remediation explanation using the configured AI provider.
func Explain(ctx context.Context, cfg Config, f model.Finding) (string, error) {
	prompt := buildDefensivePrompt(f)
	switch cfg.Provider {
	case "ollama":
		return callOllama(ctx, cfg, prompt)
	case "openai":
		return callOpenAI(ctx, cfg, prompt)
	case "gemini":
		return callGemini(ctx, cfg, prompt)
	default:
		return "", fmt.Errorf("unsupported AI provider %q (supported: ollama, gemini, openai)", cfg.Provider)
	}
}

// Redact removes credential-like assignments and bearer tokens before text leaves the process.
func Redact(text string) string {
	out := redactRe.ReplaceAllString(text, "$1=[REDACTED]")
	return bearerRe.ReplaceAllString(out, "$1[REDACTED]")
}

func buildDefensivePrompt(f model.Finding) string {
	return fmt.Sprintf(
		"You are a defensive Android & iOS Application Security engineer. Explain the following OWASP MASVS configuration finding clearly for a developer, outline its business/security risk, and provide a concise hardened configuration fix. Do not provide exploitation steps or bypass techniques.\n\nID: %s\nSeverity: %s\nControl: %s\nTitle: %s\nFile: %s\nSummary: %s\nCurrent: %s\nSuggested Fix: %s",
		f.ID, f.Severity, f.MASVS, f.Title, f.File, Redact(f.Summary), Redact(f.Current), Redact(f.Remediation),
	)
}

func callOllama(ctx context.Context, cfg Config, prompt string) (string, error) {
	body, err := json.Marshal(map[string]any{
		"model":  cfg.Model,
		"prompt": prompt,
		"stream": false,
	})
	if err != nil {
		return "", err
	}
	endpoint := strings.TrimRight(cfg.Host, "/") + "/api/generate"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	client := &http.Client{Timeout: 45 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("ollama unreachable at %s: %w", cfg.Host, err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode >= 300 {
		return "", fmt.Errorf("ollama returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	var out struct {
		Response string `json:"response"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return "", err
	}
	return strings.TrimSpace(out.Response), nil
}

func callOpenAI(ctx context.Context, cfg Config, prompt string) (string, error) {
	key := strings.TrimSpace(os.Getenv("OPENAI_API_KEY"))
	if key == "" {
		return "", fmt.Errorf("OPENAI_API_KEY is not set")
	}
	base := strings.TrimSpace(os.Getenv("OPENAI_BASE_URL"))
	if base == "" {
		base = "https://api.openai.com/v1"
	}
	body, err := json.Marshal(map[string]any{
		"model": cfg.Model,
		"messages": []map[string]string{
			{"role": "system", "content": "You provide concise defensive Android & iOS security remediation advice."},
			{"role": "user", "content": prompt},
		},
	})
	if err != nil {
		return "", err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(base, "/")+"/chat/completions", bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+key)
	client := &http.Client{Timeout: 45 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode >= 300 {
		return "", fmt.Errorf("openai-compatible API returned HTTP %d", resp.StatusCode)
	}
	var out struct {
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return "", err
	}
	if len(out.Choices) == 0 {
		return "", fmt.Errorf("empty AI response")
	}
	return strings.TrimSpace(out.Choices[0].Message.Content), nil
}

func callGemini(ctx context.Context, cfg Config, prompt string) (string, error) {
	key := strings.TrimSpace(os.Getenv("GEMINI_API_KEY"))
	if key == "" {
		return "", fmt.Errorf("GEMINI_API_KEY is not set")
	}
	base := strings.TrimSpace(os.Getenv("GEMINI_BASE_URL"))
	if base == "" {
		base = "https://generativelanguage.googleapis.com"
	}
	endpoint := fmt.Sprintf("%s/v1beta/models/%s:generateContent", strings.TrimRight(base, "/"), url.PathEscape(cfg.Model))
	body, err := json.Marshal(map[string]any{
		"contents": []map[string]any{
			{"parts": []map[string]string{{"text": prompt}}},
		},
	})
	if err != nil {
		return "", err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("x-goog-api-key", key)
	client := &http.Client{Timeout: 45 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode >= 300 {
		return "", fmt.Errorf("gemini API returned HTTP %d", resp.StatusCode)
	}
	var out struct {
		Candidates []struct {
			Content struct {
				Parts []struct {
					Text string `json:"text"`
				} `json:"parts"`
			} `json:"content"`
		} `json:"candidates"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return "", err
	}
	if len(out.Candidates) == 0 || len(out.Candidates[0].Content.Parts) == 0 {
		return "", fmt.Errorf("empty Gemini response")
	}
	return strings.TrimSpace(out.Candidates[0].Content.Parts[0].Text), nil
}
