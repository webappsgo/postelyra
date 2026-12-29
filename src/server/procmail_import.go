package server

import (
	"bufio"
	"errors"
	"fmt"
	"net/mail"
	"path"
	"strings"
)

const (
	maxProcmailImportBytes = 1 << 20
	maxProcmailRecipes     = 1000
)

type procmailFinding struct {
	Line   int    `json:"line"`
	Code   string `json:"code"`
	Reason string `json:"reason"`
}

type procmailImportResult struct {
	Sieve       string            `json:"sieve"`
	Converted   int               `json:"converted"`
	CanApply    bool              `json:"can_apply"`
	Unsupported []procmailFinding `json:"unsupported"`
	Warnings    []procmailFinding `json:"warnings"`
}

type procmailImportRequest struct {
	Source string `json:"source"`
}

type procmailRecipe struct {
	line               int
	flags              string
	lockfile           string
	lockRequested      bool
	conditions         []string
	action             string
	actionLine         int
	trailingWhitespace bool
}

func translateProcmailRecipes(raw []byte) (procmailImportResult, error) {
	result := procmailImportResult{Unsupported: []procmailFinding{}, Warnings: []procmailFinding{}}
	if len(raw) == 0 || len(raw) > maxProcmailImportBytes {
		return result, errors.New("procmail import must contain between one byte and one mebibyte")
	}

	lines := make([]string, 0, 128)
	scanner := bufio.NewScanner(strings.NewReader(string(raw)))
	scanner.Buffer(make([]byte, 4096), maxProcmailImportBytes)
	for scanner.Scan() {
		lines = append(lines, strings.TrimSuffix(scanner.Text(), "\r"))
	}
	if err := scanner.Err(); err != nil {
		return result, errors.New("procmail import contains an overlong line")
	}

	var sieve strings.Builder
	variables := map[string]string{}
	maildir := ""
	fileintoUsed := false
	recipes := 0
	for index := 0; index < len(lines); {
		lineContents := lines[index]
		line := strings.TrimSpace(lineContents)
		lineNumber := index + 1
		if line == "" || strings.HasPrefix(line, "#") {
			index++
			continue
		}
		if hasProcmailTrailingWhitespace(lineContents) && !strings.HasPrefix(line, ":0") {
			result.Unsupported = append(result.Unsupported, newProcmailFinding(lineNumber, "trailing_whitespace"))
			index++
			continue
		}
		if known, valid := applyProcmailSetting(line, variables); known {
			if !valid {
				result.Unsupported = append(result.Unsupported, newProcmailFinding(lineNumber, "unsafe_setting"))
			} else {
				result.Warnings = append(result.Warnings, newProcmailFinding(lineNumber, "setting_not_imported"))
				if value, ok := variables["MAILDIR"]; ok {
					maildir = value
				}
			}
			index++
			continue
		}
		if !strings.HasPrefix(line, ":0") {
			result.Unsupported = append(result.Unsupported, newProcmailFinding(lineNumber, "global_syntax"))
			index++
			continue
		}
		recipes++
		if recipes > maxProcmailRecipes {
			return result, errors.New("procmail import exceeds one thousand recipes")
		}
		recipe := parseProcmailRecipeHeader(line, lineNumber)
		recipe.trailingWhitespace = hasProcmailTrailingWhitespace(lineContents)
		index++
		for index < len(lines) {
			conditionContents := lines[index]
			condition := strings.TrimSpace(conditionContents)
			if condition == "" || strings.HasPrefix(condition, "#") {
				index++
				continue
			}
			if strings.HasPrefix(condition, "*") {
				recipe.conditions = append(recipe.conditions, condition)
				recipe.trailingWhitespace = recipe.trailingWhitespace || hasProcmailTrailingWhitespace(conditionContents)
				index++
				continue
			}
			if strings.HasPrefix(condition, ":0") {
				break
			}
			recipe.action = condition
			recipe.actionLine = index + 1
			recipe.trailingWhitespace = recipe.trailingWhitespace || hasProcmailTrailingWhitespace(conditionContents)
			index++
			break
		}
		if recipe.action == "" {
			result.Unsupported = append(result.Unsupported, newProcmailFinding(recipe.line, "no_action"))
			continue
		}
		translated, reasonCode, usesFileinto, broadCharacterClass := translateProcmailRecipe(recipe, variables, maildir)
		if reasonCode != "" {
			result.Unsupported = append(result.Unsupported, newProcmailFinding(recipe.line, reasonCode))
			continue
		}
		if broadCharacterClass {
			result.Warnings = append(result.Warnings, newProcmailFinding(recipe.line, "broad_character_class"))
		}
		sieve.WriteString(translated)
		fileintoUsed = fileintoUsed || usesFileinto
		result.Converted++
	}
	if recipes == 0 {
		result.Unsupported = append(result.Unsupported, newProcmailFinding(1, "no_recipes"))
	}
	if len(result.Unsupported) == 0 && result.Converted > 0 {
		result.Sieve = sieve.String()
		if fileintoUsed {
			result.Sieve = "require [\"fileinto\"];\n\n" + result.Sieve
		}
		result.CanApply = true
	}
	return result, nil
}

func parseProcmailRecipeHeader(line string, lineNumber int) procmailRecipe {
	recipe := procmailRecipe{line: lineNumber}
	if !strings.HasPrefix(line, ":0") {
		recipe.flags = "unsupported"
		return recipe
	}
	rest := strings.TrimSpace(strings.TrimPrefix(line, ":0"))
	if rest == "" {
		return recipe
	}
	fields := strings.Fields(rest)
	if len(fields) != 1 {
		recipe.flags = "unsupported"
		return recipe
	}
	if strings.Contains(fields[0], ":") {
		parts := strings.SplitN(fields[0], ":", 2)
		recipe.flags, recipe.lockfile, recipe.lockRequested = parts[0], parts[1], true
	} else {
		recipe.flags = fields[0]
	}
	return recipe
}

func translateProcmailRecipe(recipe procmailRecipe, variables map[string]string, maildir string) (string, string, bool, bool) {
	if recipe.trailingWhitespace {
		return "", "trailing_whitespace", false, false
	}
	if recipe.lockRequested || (recipe.flags != "" && recipe.flags != "D") {
		return "", "flags_lock", false, false
	}
	if strings.HasPrefix(recipe.action, "!!") {
		return "", "variable_forward", false, false
	}
	if len(recipe.conditions) > 20 {
		return "", "conditions_limit", false, false
	}
	action, reasonCode, usesFileinto := translateProcmailAction(recipe.action, variables, maildir)
	if reasonCode != "" {
		return "", reasonCode, false, false
	}
	comparator := "i;ascii-casemap"
	if recipe.flags == "D" {
		comparator = "i;octet"
	}
	conditions := make([]string, 0, len(recipe.conditions))
	broadCharacterClass := false
	for _, condition := range recipe.conditions {
		negated := strings.HasPrefix(condition, "* !")
		pattern := strings.TrimSpace(strings.TrimPrefix(condition, "*"))
		if negated {
			pattern = strings.TrimSpace(strings.TrimPrefix(pattern, "!"))
		}
		header, matchType, values, characterClass, ok := parseProcmailHeaderMatch(pattern)
		if !ok {
			return "", "condition", false, false
		}
		quotedValues := make([]string, 0, len(values))
		for _, value := range values {
			quotedValues = append(quotedValues, `"`+sieveQuoted(value)+`"`)
		}
		valueList := quotedValues[0]
		if len(quotedValues) > 1 {
			valueList = "[" + strings.Join(quotedValues, ", ") + "]"
		}
		test := fmt.Sprintf(`header :comparator "%s" %s "%s" %s`, comparator, matchType, sieveQuoted(header), valueList)
		if negated {
			test = "not " + test
		}
		conditions = append(conditions, test)
		broadCharacterClass = broadCharacterClass || characterClass
	}
	var out strings.Builder
	if len(conditions) != 0 {
		out.WriteString("if allof (\n")
		for index, condition := range conditions {
			out.WriteString("  ")
			out.WriteString(condition)
			if index+1 < len(conditions) {
				out.WriteString(",")
			}
			out.WriteString("\n")
		}
		out.WriteString(") {\n  ")
	}
	out.WriteString(action)
	out.WriteString("\n")
	out.WriteString("stop;\n")
	if len(conditions) != 0 {
		out.WriteString("}\n")
	}
	out.WriteString("\n")
	return out.String(), "", usesFileinto, broadCharacterClass
}

func newProcmailFinding(line int, code string) procmailFinding {
	reasons := map[string]string{
		"global_syntax":         "global settings, includes, and non-recipe syntax require operator review",
		"unsafe_setting":        "path setting uses unsupported or unsafe expansion",
		"setting_not_imported":  "Procmail settings are not copied into Sieve",
		"no_action":             "recipe has no single-line action",
		"no_recipes":            "no recipes were found",
		"flags_lock":            "recipe flags and lock files cannot be represented safely in Sieve",
		"other_action":          "file delivery, commands, and other actions require operator review",
		"variable_forward":      "forwarding with Procmail variable expansion requires operator review",
		"destination":           "forward destination must be one literal email address",
		"conditions_limit":      "recipe has more than twenty conditions",
		"condition":             "condition is outside the supported anchored-literal, .*literal, or simple character-class header patterns",
		"broad_character_class": "character-class matching is converted literally and may be broader than a tag intended as text",
		"trailing_whitespace":   "trailing whitespace may change Procmail matching and requires operator review",
	}
	return procmailFinding{Line: line, Code: code, Reason: reasons[code]}
}

func hasProcmailTrailingWhitespace(line string) bool {
	return strings.TrimRight(line, " \t") != line
}

func applyProcmailSetting(line string, variables map[string]string) (bool, bool) {
	separator := strings.IndexByte(line, '=')
	if separator < 1 {
		return false, false
	}
	name, value := line[:separator], line[separator+1:]
	switch name {
	case "ORGMAIL", "MAILDIR", "DEFAULT", "JUNKDIR", "VIRUSDIR":
		resolved, ok := expandProcmailPath(value, variables)
		if !ok {
			return true, false
		}
		variables[name] = resolved
		return true, true
	case "DROPPRIVS", "SHELL", "LOGFILE":
		return true, true
	default:
		return false, false
	}
}

func expandProcmailPath(value string, variables map[string]string) (string, bool) {
	if value == "" || len(value) > 1024 {
		return "", false
	}
	var expanded strings.Builder
	for index := 0; index < len(value); index++ {
		character := value[index]
		if character == '$' {
			start := index + 1
			index = start
			for index < len(value) && ((value[index] >= 'A' && value[index] <= 'Z') || (value[index] >= 'a' && value[index] <= 'z') || (value[index] >= '0' && value[index] <= '9') || value[index] == '_') {
				index++
			}
			if start == index {
				return "", false
			}
			name := value[start:index]
			index--
			if name == "HOME" {
				expanded.WriteString("/__postelyra_home__")
				continue
			}
			resolved, ok := variables[name]
			if !ok {
				return "", false
			}
			expanded.WriteString(resolved)
			continue
		}
		if !strings.ContainsRune("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789/._-", rune(character)) {
			return "", false
		}
		expanded.WriteByte(character)
	}
	resolved := expanded.String()
	if !path.IsAbs(resolved) {
		return "", false
	}
	for _, segment := range strings.Split(resolved, "/") {
		if segment == ".." {
			return "", false
		}
	}
	resolved = path.Clean(resolved)
	if resolved == "/" {
		return "", false
	}
	return resolved, true
}

func translateProcmailAction(action string, variables map[string]string, maildir string) (string, string, bool) {
	if strings.HasPrefix(action, "!") {
		destination := strings.TrimSpace(strings.TrimPrefix(action, "!"))
		address, err := mail.ParseAddress(destination)
		if err != nil || address.Address != destination || strings.ContainsAny(destination, " \t,;") {
			return "", "destination", false
		}
		return "redirect \"" + sieveQuoted(address.Address) + "\";", "", false
	}
	variable := strings.TrimSpace(action)
	if variable == "~" {
		return `fileinto "~";`, "", true
	}
	if !strings.HasPrefix(variable, "$") || strings.ContainsAny(variable, " \t\r\n") {
		return "", "other_action", false
	}
	name := variable[1:]
	if name == "" {
		return "", "other_action", false
	}
	target, ok := variables[name]
	if !ok || maildir == "" {
		return "", "other_action", false
	}
	switch {
	case name == "DEFAULT" && target == path.Join(maildir, "new"):
		return "keep;", "", false
	case (name == "JUNKDIR" || name == "VIRUSDIR") && target == path.Join(maildir, ".Junk", "new"):
		return "fileinto \"Spam\";", "", true
	default:
		return "", "other_action", false
	}
}

func parseProcmailHeaderMatch(pattern string) (string, string, []string, bool, bool) {
	if !strings.HasPrefix(pattern, "^") {
		return "", "", nil, false, false
	}
	colon := strings.IndexByte(pattern, ':')
	if colon < 2 {
		return "", "", nil, false, false
	}
	header := pattern[1:colon]
	for index := 0; index < len(header); index++ {
		character := header[index]
		if character < 33 || character > 126 || character == ':' {
			return "", "", nil, false, false
		}
	}
	valuePattern := pattern[colon+1:]
	matchType := ":is"
	characterClass := false
	var values []string
	if strings.HasPrefix(valuePattern, ".*[") && strings.HasSuffix(valuePattern, "]") && !strings.HasSuffix(valuePattern, "$") {
		class := valuePattern[3 : len(valuePattern)-1]
		seen := make(map[byte]struct{}, len(class))
		for index := 0; index < len(class); index++ {
			value := class[index]
			isASCIIAlphanumeric := (value >= 'A' && value <= 'Z') || (value >= 'a' && value <= 'z') || (value >= '0' && value <= '9')
			if !isASCIIAlphanumeric {
				return "", "", nil, false, false
			}
			if _, exists := seen[value]; !exists {
				values = append(values, string(value))
				seen[value] = struct{}{}
			}
		}
		if len(values) == 0 || len(values) > 64 {
			return "", "", nil, false, false
		}
		return header, ":contains", values, true, true
	}
	switch {
	case strings.HasPrefix(valuePattern, " *") && strings.HasSuffix(valuePattern, "$"):
		valuePattern = valuePattern[2 : len(valuePattern)-1]
	case strings.HasPrefix(valuePattern, ".*") && strings.HasSuffix(valuePattern, "$" ):
		glob, ok := procmailWildcardSequence(valuePattern[2:len(valuePattern)-1])
		if !ok {
			return "", "", nil, false, false
		}
		matchType = ":matches"
		return header, matchType, []string{"*" + glob}, false, true
	case strings.HasPrefix(valuePattern, ".*") && !strings.HasSuffix(valuePattern, "$"):
		if strings.Contains(valuePattern[2:], ".*") {
			glob, ok := procmailWildcardSequence(valuePattern[2:])
			if !ok {
				return "", "", nil, false, false
			}
			matchType = ":matches"
			return header, matchType, []string{"*" + glob + "*"}, false, true
		}
		matchType = ":contains"
		valuePattern = valuePattern[2:]
	default:
		return "", "", nil, false, false
	}
	var value strings.Builder
	for index := 0; index < len(valuePattern); index++ {
		character := valuePattern[index]
		if character == '\\' {
			index++
			if index == len(valuePattern) || !strings.ContainsRune(`\\.^$*+?()[]{}|`, rune(valuePattern[index])) {
				return "", "", nil, false, false
			}
			value.WriteByte(valuePattern[index])
			continue
		}
		if strings.ContainsRune(`\\.^$*+?()[]{}|`, rune(character)) || character < 32 || character == 127 {
			return "", "", nil, false, false
		}
		value.WriteByte(character)
	}
	return header, matchType, []string{value.String()}, characterClass, true
}

func procmailWildcardSequence(pattern string) (string, bool) {
	var glob strings.Builder
	for index := 0; index < len(pattern); index++ {
		character := pattern[index]
		if character == '.' && index+1 < len(pattern) && pattern[index+1] == '*' {
			glob.WriteByte('*')
			index++
			continue
		}
		if character == '\\' {
			index++
			if index == len(pattern) || !strings.ContainsRune(`\\.^$*+?()[]{}|`, rune(pattern[index])) {
				return "", false
			}
			character = pattern[index]
		} else if strings.ContainsRune(`\\.^$*+?()[]{}|`, rune(character)) || character < 32 || character == 127 {
			return "", false
		}
		if strings.ContainsRune(`*?\\`, rune(character)) {
			glob.WriteByte('\\')
		}
		glob.WriteByte(character)
	}
	return glob.String(), true
}

func sieveQuoted(value string) string {
	value = strings.ReplaceAll(value, `\`, `\\`)
	return strings.ReplaceAll(value, `"`, `\"`)
}
