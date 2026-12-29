package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

func shellHelpRequested(args []string) (string, bool) {
	for index, arg := range args {
		if arg == "--shell" && index+1 < len(args) && args[index+1] == "--help" {
			shell := ""
			if index+2 < len(args) {
				shell = args[index+2]
			}
			return shell, true
		}
		if arg == "--shell=--help" {
			return "", true
		}
	}
	return "", false
}

func adminHelpRequested(args []string) (string, bool) {
	for index, arg := range args {
		if arg != "--admin" && !strings.HasPrefix(arg, "--admin=") {
			continue
		}
		topic := ""
		if strings.HasPrefix(arg, "--admin=") {
			topic = strings.TrimPrefix(arg, "--admin=")
			index++
		} else {
			index++
			if index < len(args) && args[index] != "--help" {
				topic = args[index]
				index++
			}
		}
		if index < len(args) && args[index] == "--help" {
			return topic, true
		}
	}
	return "", false
}

func handleShellCommand(command string, args []string, output io.Writer) error {
	shell := detectShell()
	if len(args) > 0 {
		shell = strings.ToLower(filepath.Base(args[0]))
	}
	if len(args) > 1 {
		return usageError{errors.New("usage: --shell [completions|init] [SHELL]")}
	}
	binary := filepath.Base(name)
	switch command {
	case "completions":
		body, err := shellCompletions(shell, binary)
		if err != nil {
			return err
		}
		if _, err := io.WriteString(output, body); err != nil {
			return fmt.Errorf("write %s completions: %w", shell, err)
		}
		return nil
	case "init":
		body, err := shellInit(shell, binary)
		if err != nil {
			return err
		}
		if _, err := io.WriteString(output, body); err != nil {
			return fmt.Errorf("write %s shell init: %w", shell, err)
		}
		return nil
	default:
		return usageError{fmt.Errorf("unknown shell command %q; use completions or init", command)}
	}
}

func detectShell() string {
	if value := strings.TrimSpace(getenv("SHELL")); value != "" {
		return strings.ToLower(filepath.Base(value))
	}
	return "bash"
}

var getenv = func(key string) string {
	return os.Getenv(key)
}

func shellCompletions(shell, binary string) (string, error) {
	quoted := shellQuote(binary)
	function := shellFunctionName(binary)
	switch shell {
	case "bash":
		return fmt.Sprintf("_%s_complete() {\n  local IFS=$'\\n'\n  COMPREPLY=( $(%s __complete -- \"${COMP_WORDS[@]:1}\" 2>/dev/null) )\n}\ncomplete -o nospace -F _%s_complete -- %s\n", function, quoted, function, quoted), nil
	case "zsh":
		return fmt.Sprintf("#compdef %s\n_%s_complete() {\n  local -a suggestions\n  suggestions=(\"${(@f)$(%s __complete -- \"${words[2,-1]}\" 2>/dev/null)}\")\n  _describe 'postelyra command' suggestions\n}\ncompdef _%s_complete %s\n", quoted, function, quoted, function, quoted), nil
	case "fish":
		return fmt.Sprintf("complete -c %s -f -a '(%s __complete -- (commandline -opc) (commandline -ct))'\n", quoted, quoted), nil
	case "powershell", "pwsh":
		return fmt.Sprintf("Register-ArgumentCompleter -Native -CommandName '%s' -ScriptBlock { param($wordToComplete, $commandAst, $cursorPosition) $parts = @($commandAst.CommandElements | ForEach-Object { $_.ToString() }); if ($parts.Length -gt 1) { & '%s' __complete -- $parts[1..($parts.Length - 1)] } else { & '%s' __complete -- $wordToComplete } | Where-Object { $_ -like \"$wordToComplete*\" } }\n", powershellQuote(binary), powershellQuote(binary), powershellQuote(binary)), nil
	case "sh", "dash", "ksh":
		return "", usageError{fmt.Errorf("shell %q does not support programmable completions", shell)}
	default:
		return "", fmt.Errorf("unsupported shell %q; use bash, zsh, fish, powershell, or pwsh", shell)
	}
}

func shellInit(shell, binary string) (string, error) {
	quoted := shellQuote(binary)
	switch shell {
	case "bash", "zsh":
		return fmt.Sprintf("source <(%s --shell completions %s)\n", quoted, shell), nil
	case "fish":
		return fmt.Sprintf("%s --shell completions fish | source\n", quoted), nil
	case "sh", "dash", "ksh":
		return fmt.Sprintf("# %s: %s has no programmable completion, nothing to load\n", binary, shell), nil
	case "powershell", "pwsh":
		return fmt.Sprintf("Invoke-Expression (& '%s' --shell completions powershell)\n", powershellQuote(binary)), nil
	default:
		return "", fmt.Errorf("unsupported shell %q; use bash, zsh, fish, powershell, or pwsh", shell)
	}
}

func printShellHelp(output io.Writer, shell string, languages ...string) error {
	language := "en"
	if len(languages) > 0 {
		language = languages[0]
	}
	if shell == "" {
		shell = "bash"
	}
	_, err := fmt.Fprint(output, cliTranslateFormat(language, "shell_help", map[string]string{"name": name, "shell": shell}))
	if err != nil {
		return fmt.Errorf("write shell help: %w", err)
	}
	return nil
}

func printCompletionCandidates(output io.Writer, args []string) error {
	for len(args) > 0 && args[0] == "--" {
		args = args[1:]
	}
	candidates := completionCandidates(args)
	if len(args) > 0 {
		prefix := args[len(args)-1]
		filtered := candidates[:0]
		for _, candidate := range candidates {
			if strings.HasPrefix(candidate, prefix) {
				filtered = append(filtered, candidate)
			}
		}
		candidates = filtered
	}
	sort.Strings(candidates)
	for _, candidate := range candidates {
		if _, err := fmt.Fprintln(output, candidate); err != nil {
			return fmt.Errorf("write shell completion: %w", err)
		}
	}
	return nil
}

func completionCandidates(words []string) []string {
	commands := []string{"login", "logout", "status", "test", "list", "get", "create", "update", "delete", "--admin", "--admin-path", "--shell", "--server", "--token", "--token-file", "--user", "--output", "--config", "--lang", "--color", "--debug", "--help", "--version"}
	colorModes := []string{"auto", "on", "off"}
	outputFormats := []string{"json", "table", "plain"}
	languages := []string{"en", "es", "fr", "ar", "de", "it"}
	if len(words) > 0 && words[len(words)-1] == "--color" || len(words) > 1 && words[len(words)-2] == "--color" {
		return colorModes
	}
	if len(words) > 0 && words[len(words)-1] == "--output" || len(words) > 1 && words[len(words)-2] == "--output" {
		return outputFormats
	}
	if len(words) > 0 && words[len(words)-1] == "--lang" || len(words) > 1 && words[len(words)-2] == "--lang" {
		return languages
	}
	resources := []string{"domains", "users", "mailboxes", "aliases", "forwards", "orgs", "tokens", "sessions", "security", "notifications"}
	actions := []string{"list", "get", "create", "update", "delete"}
	adminResources := []string{"users", "server", "backup", "settings", "ssl", "nodes", "domains", "mail", "logs", "metrics", "security", "network", "orgs", "invites"}
	if len(words) == 0 {
		return commands
	}
	if words[0] == "--admin" {
		if len(words) <= 2 {
			return adminResources
		}
		resource, actionIndex := words[1], 2
		if resource == "server" {
			if len(words) <= 3 {
				return []string{"status", "health", "about", "version", "config", "logs", "settings"}
			}
			return []string{"get", "update", "set"}
		}
		if resource == "request" && len(words) <= 3 {
			return []string{"GET", "POST", "PUT", "PATCH", "DELETE"}
		}
		if resource == "backup" && len(words) <= actionIndex+1 {
			return []string{"list", "create", "get", "delete", "restore", "test", "settings"}
		}
		if len(words) <= actionIndex+1 {
			return actions
		}
		return nil
	}
	if words[0] == "--shell" {
		if len(words) <= 2 {
			return []string{"completions", "init"}
		}
		if words[1] == "completions" {
			return []string{"bash", "zsh", "fish", "powershell", "pwsh"}
		}
		if words[1] == "init" {
			return []string{"bash", "zsh", "fish", "sh", "dash", "ksh", "powershell", "pwsh"}
		}
	}
	if words[0] == "--update" {
		return []string{"check", "yes"}
	}
	switch words[0] {
	case "list", "get", "create", "update", "delete":
		if len(words) <= 2 {
			return resources
		}
	case "__complete":
		return nil
	}
	return nil
}

func shellFunctionName(binary string) string {
	var value strings.Builder
	for _, character := range strings.ToLower(binary) {
		if character >= 'a' && character <= 'z' || character >= '0' && character <= '9' {
			value.WriteRune(character)
		} else {
			value.WriteByte('_')
		}
	}
	return value.String()
}

func shellQuote(value string) string {
	return "'" + strings.ReplaceAll(value, "'", "'\\''") + "'"
}

func powershellQuote(value string) string {
	return strings.ReplaceAll(value, "'", "''")
}
