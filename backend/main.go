package main

import (
	"context"
	"encoding/json"
	"fmt"

	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	anthropic "github.com/anthropics/anthropic-sdk-go"
	openai "github.com/sashabaranov/go-openai"
	sitter "github.com/smacker/go-tree-sitter"
	"github.com/smacker/go-tree-sitter/bash"
	"github.com/smacker/go-tree-sitter/c"
	"github.com/smacker/go-tree-sitter/cpp"
	"github.com/smacker/go-tree-sitter/golang"
	"github.com/smacker/go-tree-sitter/java"
	"github.com/smacker/go-tree-sitter/javascript"
	"github.com/smacker/go-tree-sitter/php"
	"github.com/smacker/go-tree-sitter/python"
)

const (
	// CodebasePathPrefix defines the root directory of the codebase to analyze.
	// Adjust this path as needed relative to where the backend server is run.
	CodebasePathPrefix = "/saved_plugins/"
	// LineThreshold determines the maximum number of lines a file can have
	// before we extract only the relevant function context instead of the whole file.
	LineThreshold = 250

	prompt = `is there any way a command execution vulnerability is possible in this code at line %d? 
can this class be abused as a exec wrapper? deeply analyze this code, but answer only with YES or NO 
to both questions. I repeat, the answer must be "<ANSWER1>,<ANSWER2>" where ANSWERX should be either YES or NO.`
)

type ValidateRequest struct {
	Path       string `json:"path"`
	LineNumber int    `json:"line_number"`
}

func statusHandler(w http.ResponseWriter, r *http.Request) {
	fmt.Fprintf(w, "OK")
}

func validateHandler(w http.ResponseWriter, r *http.Request, contextExtractor func(string, int, int) (string, int, error), aiPrompt func(string) (string, error)) {
	if r.Method != http.MethodPost {
		http.Error(w, "Only POST method is allowed", http.StatusMethodNotAllowed)
		return
	}

	var req ValidateRequest
	decoder := json.NewDecoder(r.Body)
	if err := decoder.Decode(&req); err != nil {
		http.Error(w, "Invalid request body", http.StatusBadRequest)
		log.Printf("Error decoding request body: %v", err)
		return
	}
	defer r.Body.Close()

	log.Printf("Received path: %s, line number: %d", req.Path, req.LineNumber)
	fmt.Fprintf(w, "Received path: %s, line number: %d\n", req.Path, req.LineNumber)

	context, relativeLineNumber, err := contextExtractor(req.Path, req.LineNumber, LineThreshold)
	if err != nil {
		http.Error(w, "Failed to extract context", http.StatusInternalServerError)
		log.Printf("Error extracting context: %v", err)
		return
	}

	// TODO: adapt line number to the context
	localPrompt := context + "\n\n" + fmt.Sprintf(prompt, relativeLineNumber)
	log.Printf("Local prompt: %s", localPrompt)

	response, err := aiPrompt(localPrompt)
	if err != nil {
		http.Error(w, "Failed to send OpenAI prompt", http.StatusInternalServerError)
		log.Printf("Error sending OpenAI prompt: %v", err)
		return
	}

	fmt.Fprintf(w, "Response: %s", response)
}

func getCode(w http.ResponseWriter, r *http.Request, contextExtractor func(string, int, int) (string, int, error)) {
	if r.Method != http.MethodPost {
		http.Error(w, "Only POST method is allowed", http.StatusMethodNotAllowed)
		return
	}

	var req ValidateRequest
	decoder := json.NewDecoder(r.Body)
	if err := decoder.Decode(&req); err != nil {
		http.Error(w, "Invalid request body", http.StatusBadRequest)
		log.Printf("Error decoding request body: %v", err)
		return
	}
	defer r.Body.Close()

	log.Printf("Received path: %s, line number: %d", req.Path, req.LineNumber)

	context, lineNumberInContext, err := contextExtractor(req.Path, req.LineNumber, 0)
	if err != nil {
		http.Error(w, "Failed to extract context", http.StatusInternalServerError)
		log.Printf("Error extracting context: %v", err)
		return
	}

	response := struct {
		Context             string `json:"context"`
		LineNumberInContext int    `json:"lineNumberInContext"`
	}{
		Context:             context,
		LineNumberInContext: lineNumberInContext,
	}
	json.NewEncoder(w).Encode(response)
}

func corsMiddleware(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "http://localhost:8080") // Allow specific origin
		w.Header().Set("Access-Control-Allow-Methods", "POST, GET, OPTIONS, PUT, DELETE")
		w.Header().Set("Access-Control-Allow-Headers", "Accept, Content-Type, Content-Length, Accept-Encoding, X-CSRF-Token, Authorization")

		if r.Method == "OPTIONS" {
			w.WriteHeader(http.StatusOK)
			return
		}

		next(w, r)
	}
}

// Function Queries for Tree-sitter
// These aim to capture common function/method definition patterns.
// They might need refinement for edge cases in each language.
var functionQueries = map[string]string{
	"go":   `[(function_declaration) @func (method_declaration) @func]`,                                                   // Updated Go query
	"py":   `[(function_definition) @func ((decorated_definition definition: (function_definition))) @func]`,              // Python
	"js":   `[(function_declaration) @func (function_expression) @func (arrow_function) @func (method_definition) @func]`, // JavaScript
	"php":  `[(function_definition) @func (method_declaration) @func]`,                                                    // PHP
	"java": `[(method_declaration) @func (constructor_declaration) @func]`,                                                // Java
	"c":    `(function_definition) @func`,                                                                                 // C
	"cpp":  `[(function_definition) @func (constructor_or_destructor_definition) @func]`,                                  // C++
	"sh":   `(function_definition) @func`,                                                                                 // Bash
}

func getLanguage(ext string) *sitter.Language {
	switch ext {
	case ".go":
		return golang.GetLanguage()
	case ".py":
		return python.GetLanguage()
	case ".js", ".jsx", ".ts", ".tsx": // Grouping JS/TS variants
		return javascript.GetLanguage()
	case ".php":
		return php.GetLanguage()
	case ".java":
		return java.GetLanguage()
	case ".c", ".h":
		return c.GetLanguage()
	case ".cpp", ".hpp", ".cc", ".cxx", ".hxx":
		return cpp.GetLanguage()
	case ".sh", ".bash":
		return bash.GetLanguage()
	default:
		return nil
	}
}

func contextExtractor(relativePath string, lineNumber int, localThreshold int) (string, int, error) {
	absPath := filepath.Join(CodebasePathPrefix, relativePath)
	absPath, err := filepath.Abs(absPath)
	if err != nil {
		return "", lineNumber, fmt.Errorf("failed to get absolute path for %s: %w", relativePath, err)
	}

	contentBytes, err := os.ReadFile(absPath)
	if err != nil {
		if os.IsNotExist(err) {
			return "", lineNumber, fmt.Errorf("file not found: %s", absPath)
		}
		return "", lineNumber, fmt.Errorf("failed to read file %s: %w", absPath, err)
	}
	content := string(contentBytes)
	lines := strings.Split(content, "\n")
	numLines := len(lines)

	if numLines < localThreshold {
		log.Printf("File %s has %d lines (less than threshold %d), returning full content.", absPath, numLines, localThreshold)
		return content, lineNumber, nil
	}

	log.Printf("File %s has %d lines (>= threshold %d), attempting to extract function context.", absPath, numLines, LineThreshold)

	ext := strings.ToLower(filepath.Ext(absPath))
	lang := getLanguage(ext)
	if lang == nil {
		log.Printf("Unsupported file type for function extraction: %s. Returning full file.", ext)
		return content, lineNumber, nil
	}

	langShort := strings.TrimPrefix(ext, ".")
	if langShort == "jsx" || langShort == "ts" || langShort == "tsx" {
		langShort = "js"
	} else if langShort == "h" {
		langShort = "c"
	} else if langShort == "hpp" || langShort == "cc" || langShort == "cxx" || langShort == "hxx" {
		langShort = "cpp"
	} else if langShort == "bash" {
		langShort = "sh"
	}
	queryString, querySupported := functionQueries[langShort]
	if !querySupported {
		log.Printf("No function query defined for language key: %s (%s). Returning full file.", langShort, ext)
		return content, lineNumber, nil
	}

	parser := sitter.NewParser()
	parser.SetLanguage(lang)
	tree, err := parser.ParseCtx(context.Background(), nil, contentBytes)
	if err != nil {
		return "", lineNumber, fmt.Errorf("failed to parse file %s with tree-sitter: %w", absPath, err)
	}
	defer tree.Close()

	query, err := sitter.NewQuery([]byte(queryString), lang)
	if err != nil {
		return "", lineNumber, fmt.Errorf("failed to create tree-sitter query for %s: %w", langShort, err)
	}
	defer query.Close()

	qc := sitter.NewQueryCursor()
	defer qc.Close()

	qc.Exec(query, tree.RootNode())

	var foundNodeContent []byte
	var relativeLineNumber int

	for {
		match, exists := qc.NextMatch()
		if !exists {
			break
		}

		for _, capture := range match.Captures {
			if query.CaptureNameForId(capture.Index) == "func" {
				node := capture.Node
				startPoint := node.StartPoint()
				endPoint := node.EndPoint()

				// Tree-sitter rows are 0-indexed, user input lineNumber is 1-indexed
				startLine := int(startPoint.Row + 1)
				endLine := int(endPoint.Row + 1)

				if lineNumber >= startLine && lineNumber <= endLine {
					startByte := int(node.StartByte())
					endByte := int(node.EndByte())

					if startByte < 0 {
						startByte = 0
					}
					if endByte > len(contentBytes) {
						endByte = len(contentBytes)
					}

					// TODO: Potentially improve extraction to ensure full lines or include preceding comments.
					// Simple extraction based on node bytes for now.
					foundNodeContent = contentBytes[startByte:endByte]
					relativeLineNumber = lineNumber - startLine + 1
					log.Printf("Found function/method context for line %d in %s (lines %d-%d), relative line: %d", lineNumber, absPath, startLine, endLine, relativeLineNumber)
					goto Found
				}
			}
		}
	}

Found:
	if foundNodeContent == nil {
		log.Printf("Could not find function/method containing line %d in %s. Returning full file.", lineNumber, absPath)
		return content, lineNumber, nil
	}

	return string(foundNodeContent), relativeLineNumber, nil
}

func sendOpenAIPrompt(prompt string) (string, error) {
	apiKey := os.Getenv("OPENAI_API_KEY")
	if apiKey == "" {
		return "", fmt.Errorf("OPENAI_API_KEY environment variable not set")
	}
	log.Printf("Using OpenAI API key: %s", apiKey)

	client := openai.NewClient(apiKey)
	req := openai.ChatCompletionRequest{
		Model:       openai.GPT4o,
		Messages:    []openai.ChatCompletionMessage{{Role: openai.ChatMessageRoleSystem, Content: "You are ChatGPT, a helpful assistant."}, {Role: openai.ChatMessageRoleUser, Content: prompt}},
		Temperature: 0.0,
	}
	ctx := context.Background()
	resp, err := client.CreateChatCompletion(ctx, req)
	if err != nil {
		return "", fmt.Errorf("failed to create chat completion: %w", err)
	}
	if len(resp.Choices) == 0 {
		return "", fmt.Errorf("no choices returned from OpenAI API")
	}
	return resp.Choices[0].Message.Content, nil
}

func NewAgent(client *anthropic.Client) *Agent {
	return &Agent{
		client: client,
	}
}

type Agent struct {
	client *anthropic.Client
}

func sendClaudePrompt(prompt string) (string, error) {
	client := anthropic.NewClient()
	agent := NewAgent(&client)
	return agent._sendClaudePrompt(context.TODO(), prompt)
}

func (a *Agent) _sendClaudePrompt(ctx context.Context, prompt string) (string, error) {
	conversation := []anthropic.MessageParam{}

	userMessage := anthropic.NewUserMessage(anthropic.NewTextBlock(prompt))
	conversation = append(conversation, userMessage)

	message, err := a.client.Messages.New(ctx, anthropic.MessageNewParams{
		Model:     anthropic.ModelClaude3_7SonnetLatest,
		MaxTokens: int64(1024),
		Messages:  conversation,
	})

	if err != nil {
		return "", fmt.Errorf("failed to create anthropic message: %w", err)
	}

	return message.Content[0].Text, nil
}

func main() {
	http.HandleFunc("/status", corsMiddleware(statusHandler))
	http.HandleFunc("/validate", corsMiddleware(func(w http.ResponseWriter, r *http.Request) {
		validateHandler(w, r, contextExtractor, sendClaudePrompt)
	}))
	http.HandleFunc("/getCode", corsMiddleware(func(w http.ResponseWriter, r *http.Request) {
		getCode(w, r, contextExtractor)
	}))

	log.Println("Server starting on port 8081...")
	if err := http.ListenAndServe(":8081", nil); err != nil {
		log.Fatal(err)
	}
}
