// Package fwanalysis is the Go port of vendors/base.py (Python reference):
// vendor-independent network math (prefix intersect/collapse, service atoms)
// plus the cross-site analysis (link_sites, compute_paths, summarize).
//
// The internal (non-serialized) context contract, mirroring base.py:
//
//	ctx = {"obj": <Objects>, "zones": {name: {"subnets": [{"name","values","nets"}], "info": [...]}},
//	       "tunnels": {name: {"local","remote": [nets], "local_names","remote_names": [Selector]}},
//	       "data": <model.Site>, "policies": [non-implicit policies]}
//
// Phase 1 ports the functions; types.go holds the context types.
package fwanalysis
