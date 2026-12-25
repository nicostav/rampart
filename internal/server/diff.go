package server

import (
	"bytes"
	"net/http"
	"strings"

	"rampart/internal/auditexport"
	"rampart/internal/diff"
	"rampart/internal/fwanalysis"
)

// GET /api/firewalls/{id}/diff?from=<file>&to=<file>[&peers=<id>,<id>][&format=json|csv|pdf]
// compares two uploaded config files of one firewall: policies, objects,
// zones and VPN on the normalized model, the audit findings (new / resolved)
// and, when peer firewalls are named, the end-to-end paths and tunnel links
// between the compared site and its peers. `to` defaults to the active file.
// Read access to the firewall (and to every peer, same tenant, see
// reviewSites) is enough: the comparison is computed on demand, stores
// nothing and never changes which file is active. With `format` the answer is
// a download (the same shapes as the audit export).
func (s *Server) handleFirewallDiff(w http.ResponseWriter, r *http.Request) {
	fw := s.getFW(w, r, ActRead)
	if fw == nil {
		return
	}
	q := r.URL.Query()
	format := q.Get("format")
	if format != "" && !auditexport.ValidFormat(format) {
		writeErr(w, http.StatusBadRequest, "format must be json, csv or pdf")
		return
	}
	files, err := s.Store.ListFiles(fw.ID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "db error")
		return
	}
	isConfig := map[string]bool{}
	first := ""
	for _, f := range files { // ListFiles is ordered by name
		if !isCountersName(f.Name) {
			isConfig[f.Name] = true
			if first == "" {
				first = f.Name
			}
		}
	}
	from, to := q.Get("from"), q.Get("to")
	if to == "" {
		if to = fw.ActiveFile; to == "" {
			to = first
		}
	}
	for _, n := range []string{from, to} {
		if n == "" || sanitizeName(n) != n || !isConfig[n] {
			writeErr(w, http.StatusBadRequest, "from and to must name uploaded config files of this firewall")
			return
		}
	}
	if from == to {
		writeErr(w, http.StatusBadRequest, "pick two different config files to compare")
		return
	}
	var peers []string
	if p := q.Get("peers"); p != "" {
		peers = strings.Split(p, ",")
		if len(peers) > maxReviewSites-1 {
			writeErr(w, http.StatusBadRequest, "too many peer firewalls")
			return
		}
	}

	oldSide, ok := s.diffSide(w, r, fw, from, peers)
	if !ok {
		return
	}
	newSide, ok := s.diffSide(w, r, fw, to, peers)
	if !ok {
		return
	}
	res := diff.Compare(oldSide, newSide)
	res.Meta.Site = fw.Name

	rs := s.rules.Get()
	rep := auditexport.NewDiffReport(res, now(), s.version, rs.Version)
	var buf bytes.Buffer
	wf := format
	if wf == "" {
		wf = "json"
	}
	if err := auditexport.WriteDiff(&buf, wf, rep); err != nil {
		serverErr(w, r, http.StatusInternalServerError, "export_failed", "could not render the comparison", err)
		return
	}
	w.Header().Set("Content-Type", auditexport.ContentType(wf))
	if format != "" {
		w.Header().Set("Content-Disposition", `attachment; filename="`+auditexport.CompareFileName(fw.Name, rep.Generated, format)+`"`)
	}
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Write(buf.Bytes())
}

// diffSide parses one version (file) of the firewall and, with peers, links it
// to the peers' active configs to get the paths and links. It writes the error
// response itself and returns ok=false then.
func (s *Server) diffSide(w http.ResponseWriter, r *http.Request, fw *Firewall, file string, peers []string) (diff.Side, bool) {
	pr := s.cache.parseFile(s.Store, fw, file)
	if pr.err != nil {
		writeErr(w, http.StatusUnprocessableEntity, file+": "+s.publicErr(pr.err))
		return diff.Side{}, false
	}
	findings, _ := pr.findings(s.rules)
	site := pr.top.Sites[0]
	side := diff.Side{Label: file, Site: site, Findings: findings}
	if len(peers) == 0 {
		return side, true
	}
	// the peers (and the authorization of every id) come from the review
	// machinery; the compared firewall is swapped for the file being compared
	sites, _, _, ok := s.reviewSites(w, r, append([]string{fw.ID}, peers...))
	if !ok {
		return diff.Side{}, false
	}
	id := sites[0].ID
	sites[0] = fwanalysis.SiteCtx{ID: id, Ctx: pr.ctx.CloneForLinking()}
	links, paths, _, _, err := fwanalysis.LinkSitesCross(sites)
	if err != nil {
		serverErr(w, r, http.StatusInternalServerError, "link_failed", "could not link the sites", err)
		return diff.Side{}, false
	}
	side.Site.ID = id
	for _, l := range links {
		if l.A.Site == id || l.B.Site == id {
			side.Links = append(side.Links, l)
		}
	}
	for _, p := range paths {
		if p.FromSite == id || p.ToSite == id {
			side.Paths = append(side.Paths, p)
		}
	}
	return side, true
}
