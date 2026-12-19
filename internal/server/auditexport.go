package server

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strconv"

	"rampart/internal/audit"
	"rampart/internal/auditexport"
	"rampart/internal/fwanalysis"
	"rampart/internal/model"
)

// POST /api/audit/export {"ids": [...], "format": "json|csv|pdf",
// "filter": {"severity","category","family","search"}} downloads the audit findings of
// one site, or of several sites including the cross-site findings (the same
// set a multi-site review shows). The filter mirrors the UI's audit table.
// Authorization and limits are those of /api/review (reviewSites).
func (s *Server) handleAuditExport(w http.ResponseWriter, r *http.Request) {
	var body struct {
		IDs    []string           `json:"ids"`
		Format string             `json:"format"`
		Filter auditexport.Filter `json:"filter"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&body); err != nil || len(body.IDs) == 0 {
		writeErr(w, http.StatusBadRequest, "ids required")
		return
	}
	if !auditexport.ValidFormat(body.Format) {
		writeErr(w, http.StatusBadRequest, "format must be json, csv or pdf")
		return
	}
	if len(body.IDs) > maxReviewSites {
		writeErr(w, http.StatusBadRequest, "too many firewalls in one review (max "+strconv.Itoa(maxReviewSites)+")")
		return
	}
	sites, siteData, prs, ok := s.reviewSites(w, r, body.IDs)
	if !ok {
		return
	}
	rs := s.rules.Get()
	audits := map[string][]model.Finding{}
	for i := range siteData {
		findings, _ := prs[i].findings(s.rules)
		audits[siteData[i].ID] = findings
	}
	if len(sites) > 1 { // cross-site findings exist only when several sites are linked
		_, _, _, cross, err := fwanalysis.LinkSitesCross(sites)
		if err != nil {
			serverErr(w, r, http.StatusInternalServerError, "link_failed", "could not link the sites", err)
			return
		}
		for id, fs := range audit.RunCross(cross, rs) {
			for i := range siteData {
				if siteData[i].ID == id {
					audit.TagFamily(fs, siteData[i].Policies)
				}
			}
			merged := append(append([]model.Finding{}, audits[id]...), fs...)
			audit.SortFindings(merged)
			audits[id] = merged
		}
	}

	rep := &auditexport.Report{
		Generated:     now(),
		Version:       s.version,
		RulesVersion:  rs.Version,
		RulesWarnings: rs.Warnings,
		Filter:        body.Filter,
	}
	for i, sd := range siteData {
		rep.Sites = append(rep.Sites, auditexport.Site{
			Site:       sd.ID,
			Vendor:     sd.Meta.Vendor,
			ConfigDate: sd.Meta.ConfigDate,
			Findings:   body.Filter.Apply(audits[sd.ID]),
			Data:       &siteData[i],
		})
	}
	var buf bytes.Buffer
	if err := auditexport.Write(&buf, body.Format, rep); err != nil {
		serverErr(w, r, http.StatusInternalServerError, "export_failed", "could not render the export", err)
		return
	}
	scope := "review"
	if len(siteData) == 1 {
		scope = siteData[0].ID
	}
	w.Header().Set("Content-Type", auditexport.ContentType(body.Format))
	w.Header().Set("Content-Disposition", `attachment; filename="`+auditexport.FileName(scope, rep.Generated, body.Format)+`"`)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Write(buf.Bytes())
}
