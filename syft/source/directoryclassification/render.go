package directoryclassification

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// RenderMarkdown renders the mandatory directory / type decision / inclusion
// table plus the evidence used for the decision.
func RenderMarkdown(table *Table) string {
	if table == nil {
		return ""
	}
	rows := table.Rows()

	var builder strings.Builder
	builder.WriteString("# 目录类型判定表\n\n")
	builder.WriteString("| 目录 | 类型判定 | 是否计入 | 过滤依据 |\n")
	builder.WriteString("|---|---|---|---|\n")
	for _, row := range rows {
		pathCell := row.Path
		if row.Symlink {
			pathCell += " (symlink"
			if row.LinkTarget != "" {
				pathCell += " -> " + row.LinkTarget
			}
			pathCell += ")"
		}

		typeParts := make([]string, 0, len(row.Types))
		for _, typ := range row.Types {
			typeParts = append(typeParts, fmt.Sprintf("%s / %s", typ, typ.DisplayName()))
		}
		typeCell := strings.Join(typeParts, ", ")
		if row.PrimaryType != "" {
			typeCell += " [primary=" + string(row.PrimaryType) + "]"
		}

		inclusionCell := "是"
		if !row.Included {
			inclusionCell = "否"
		}
		inclusionCell += " (" + string(row.Decision) + ")"

		builder.WriteString("| ")
		builder.WriteString(markdownCell(pathCell))
		builder.WriteString(" | ")
		builder.WriteString(markdownCell(typeCell))
		builder.WriteString(" | ")
		builder.WriteString(markdownCell(inclusionCell))
		builder.WriteString(" | ")
		builder.WriteString(markdownCell(renderReasons(row.Reasons)))
		builder.WriteString(" |\n")
	}

	stats := table.Stats()
	builder.WriteString("\n")
	fmt.Fprintf(&builder, "总计 %d 个目录；计入 %d；过滤 %d；多类型 %d；符号链接 %d。\n",
		stats.Total, stats.Included, stats.Excluded, stats.MultiType, stats.SymlinkCount)
	return builder.String()
}

// RenderCSV renders stable machine-readable table rows.
func RenderCSV(table *Table) (string, error) {
	if table == nil {
		return "", nil
	}
	var builder strings.Builder
	writer := csv.NewWriter(&builder)
	header := []string{
		"path", "relative_path", "real_path", "link_target", "symlink",
		"types", "primary_type", "included", "decision", "policy_revision", "reasons",
	}
	if err := writer.Write(header); err != nil {
		return "", err
	}
	for _, row := range table.Rows() {
		record := []string{
			row.Path,
			row.RelativePath,
			row.RealPath,
			row.LinkTarget,
			strconv.FormatBool(row.Symlink),
			strings.Join(typeStrings(row.Types), ";"),
			string(row.PrimaryType),
			strconv.FormatBool(row.Included),
			string(row.Decision),
			strconv.FormatUint(row.PolicyRevision, 10),
			renderReasons(row.Reasons),
		}
		if err := writer.Write(record); err != nil {
			return "", err
		}
	}
	writer.Flush()
	if err := writer.Error(); err != nil {
		return "", err
	}
	return builder.String(), nil
}

// RenderJSON renders the table rows and statistics.
func RenderJSON(table *Table) ([]byte, error) {
	if table == nil {
		return []byte("{\"rows\":[],\"stats\":{}}"), nil
	}
	return json.MarshalIndent(struct {
		Rows  []Record `json:"rows"`
		Stats Stats    `json:"stats"`
	}{
		Rows:  table.Rows(),
		Stats: table.Stats(),
	}, "", "  ")
}

// Render dispatches by format name.
func Render(table *Table, format string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(format)) {
	case "", "markdown", "md", "text", "table":
		return RenderMarkdown(table), nil
	case "csv":
		return RenderCSV(table)
	case "json":
		data, err := RenderJSON(table)
		if err != nil {
			return "", err
		}
		return string(data), nil
	default:
		return "", fmt.Errorf("unsupported directory classification format %q", format)
	}
}

// WriteReport writes the table in the format selected by the file extension.
func WriteReport(path string, table *Table) error {
	if strings.TrimSpace(path) == "" {
		return fmt.Errorf("report path is empty")
	}
	expanded, err := expandPath(path)
	if err != nil {
		return err
	}
	format := strings.TrimPrefix(strings.ToLower(filepath.Ext(expanded)), ".")
	if format == "markdown" {
		format = "md"
	}
	contents, err := Render(table, format)
	if err != nil {
		return err
	}
	if dir := filepath.Dir(expanded); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return fmt.Errorf("create classification report directory %q: %w", dir, err)
		}
	}
	if err := os.WriteFile(expanded, []byte(contents), 0o644); err != nil {
		return fmt.Errorf("write directory classification report %q: %w", expanded, err)
	}
	return nil
}

func expandPath(path string) (string, error) {
	if path == "~" {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		return home, nil
	}
	if strings.HasPrefix(path, "~/") {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		return filepath.Join(home, path[2:]), nil
	}
	return path, nil
}

func renderReasons(reasons []Reason) string {
	parts := make([]string, 0, len(reasons))
	for _, reason := range reasons {
		part := reason.Code
		if reason.Scope != "" {
			part += "[" + reason.Scope + "]"
		}
		if reason.Type != "" {
			part += "=" + string(reason.Type)
		}
		if reason.Match != "" {
			part += " match:" + reason.Match
		}
		if reason.Detail != "" {
			part += " (" + reason.Detail + ")"
		}
		parts = append(parts, part)
	}
	return strings.Join(parts, "; ")
}

func typeStrings(types []Type) []string {
	out := make([]string, 0, len(types))
	for _, typ := range types {
		out = append(out, string(typ))
	}
	return out
}

func markdownCell(value string) string {
	value = strings.ReplaceAll(value, "|", `\|`)
	value = strings.ReplaceAll(value, "\r", " ")
	value = strings.ReplaceAll(value, "\n", " ")
	return value
}
