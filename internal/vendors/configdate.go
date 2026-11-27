package vendors

import (
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Config dates for the top-bar subtitle (model.Meta.ConfigDate, YYYY-MM-DD).
// Only formats that carry a date are covered; others return "".

var (
	// RouterOS v7: "# 2026-11-23 11:58:24 by RouterOS 7.25"
	mtDateISO = regexp.MustCompile(`(?m)^#\s*(\d{4}-\d{2}-\d{2})\s+\d{2}:\d{2}:\d{2}\s+by RouterOS`)
	// RouterOS v6: "# jan/02/2026 10:00:00 by RouterOS 6.49"
	mtDateOld = regexp.MustCompile(`(?mi)^#\s*([a-z]{3})/(\d{2})/(\d{4})\s+\d{2}:\d{2}:\d{2}\s+by RouterOS`)
)

// mtConfigDate reads the export date from the RouterOS header comment.
func mtConfigDate(text string) string {
	if m := mtDateISO.FindStringSubmatch(text); m != nil {
		return m[1]
	}
	if m := mtDateOld.FindStringSubmatch(text); m != nil {
		if t, err := time.Parse("Jan/02/2006", strings.ToUpper(m[1][:1])+strings.ToLower(m[1][1:])+"/"+m[2]+"/"+m[3]); err == nil {
			return t.Format("2006-01-02")
		}
	}
	return ""
}

// bsConfigDate converts the config's <revision><time> (unix seconds, may carry
// a fractional part) to a date.
func bsConfigDate(tree *bsNode) string {
	v := strings.TrimSpace(tree.at("revision").val("time"))
	if v == "" {
		return ""
	}
	if i := strings.IndexByte(v, '.'); i >= 0 {
		v = v[:i]
	}
	sec, err := strconv.ParseInt(v, 10, 64)
	if err != nil || sec <= 0 {
		return ""
	}
	return time.Unix(sec, 0).UTC().Format("2006-01-02")
}
