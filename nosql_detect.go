package main

import (
	"regexp"
	"sort"
	"strings"

	"go.mongodb.org/mongo-driver/bson"
)

type NoSQLiHit struct {
	Indicators []string
	Sample     string
}

var credFieldNames = map[string]bool{
	"password": true, "pass": true, "pwd": true,
	"token": true, "apikey": true, "api_key": true,
	"login": true, "username": true, "user": true, "email": true,
}

var jsSuspicious = regexp.MustCompile(`(?i)\bthis\.\w+|\bfunction\s*\(|\bsleep\s*\(|\breturn\b|\bpassword\b|\bprocess\b|\brequire\b`)

func DetectNoSQLi(cmd string, cmdDoc bson.M) (NoSQLiHit, bool) {
	cmd = strings.ToLower(cmd)

	filters := extractFilters(cmd, cmdDoc)
	if len(filters) == 0 {
		return NoSQLiHit{}, false
	}

	inds := make(map[string]struct{})
	sample := ""

	for _, f := range filters {
		h, s := scanForOperators(f, "", 0)
		for k := range h {
			inds[k] = struct{}{}
		}
		if sample == "" && s != "" {
			sample = s
		}
	}

	if len(inds) == 0 {
		return NoSQLiHit{}, false
	}

	return NoSQLiHit{
		Indicators: setToSortedSliceNoSQLi(inds),
		Sample:     sample,
	}, true
}

func extractFilters(cmd string, cmdDoc bson.M) []bson.M {
	var out []bson.M

	switch cmd {
	case "find":
		if fAny, ok := cmdDoc["filter"]; ok {
			if fm, ok := asDocM2(fAny); ok {
				out = append(out, fm)
			}
		}

	case "delete":
		if arr, ok := asArray(cmdDoc["deletes"]); ok {
			for _, it := range arr {
				m, ok := asDocM2(it)
				if !ok {
					continue
				}
				if qAny, ok := m["q"]; ok {
					if q, ok := asDocM2(qAny); ok {
						out = append(out, q)
					}
				}
			}
		}

	case "update":
		if arr, ok := asArray(cmdDoc["updates"]); ok {
			for _, it := range arr {
				m, ok := asDocM2(it)
				if !ok {
					continue
				}
				if qAny, ok := m["q"]; ok {
					if q, ok := asDocM2(qAny); ok {
						out = append(out, q)
					}
				}
			}
		}

	case "aggregate":
		if arr, ok := asArray(cmdDoc["pipeline"]); ok {
			for _, stage := range arr {
				m, ok := asDocM2(stage)
				if !ok {
					continue
				}
				if matchAny, ok := m["$match"]; ok {
					if q, ok := asDocM2(matchAny); ok {
						out = append(out, q)
					}
				}
			}
		}
	}

	return out
}

func scanForOperators(v any, parentField string, depth int) (map[string]struct{}, string) {
	if depth > 10 || v == nil {
		return nil, ""
	}

	inds := make(map[string]struct{})
	sample := ""

	switch t := v.(type) {
	case string:
		ls := strings.ToLower(t)
		if jsSuspicious.FindStringIndex(t) != nil {
			inds["js_expression_like"] = struct{}{}
			if sample == "" {
				sample = trimSampleNoSQLi(t)
			}
		}
		_ = ls

	case bson.M:
		for k, vv := range t {
			lk := strings.ToLower(k)

			if strings.HasPrefix(lk, "$") {
				inds["operator:"+lk] = struct{}{}

				if lk == "$where" {
					inds["use_$where"] = struct{}{}
					if s, ok := vv.(string); ok && sample == "" {
						sample = trimSampleNoSQLi(s)
					}
				}
				if lk == "$regex" {
					inds["use_$regex"] = struct{}{}
					if s, ok := vv.(string); ok && sample == "" {
						sample = trimSampleNoSQLi(s)
					}
				}

				h, s := scanForOperators(vv, parentField, depth+1)
				mergeSetNoSQLi(inds, h)
				if sample == "" && s != "" {
					sample = s
				}
				continue
			}

			nextParent := lk

			if credFieldNames[nextParent] {
				if m2, ok := asDocM2(vv); ok {
					for kk := range m2 {
						if strings.HasPrefix(strings.ToLower(kk), "$") {
							inds["auth_bypass_like:"+nextParent] = struct{}{}
							break
						}
					}
				}
			}

			h, s := scanForOperators(vv, nextParent, depth+1)
			mergeSetNoSQLi(inds, h)
			if sample == "" && s != "" {
				sample = s
			}
		}

	case map[string]any:
		return scanForOperators(bson.M(t), parentField, depth)

	case bson.A:
		for _, it := range t {
			h, s := scanForOperators(it, parentField, depth+1)
			mergeSetNoSQLi(inds, h)
			if sample == "" && s != "" {
				sample = s
			}
		}

	case []any:
		for _, it := range t {
			h, s := scanForOperators(it, parentField, depth+1)
			mergeSetNoSQLi(inds, h)
			if sample == "" && s != "" {
				sample = s
			}
		}

	case bson.D:
		m := bson.M{}
		for _, e := range t {
			m[e.Key] = e.Value
		}
		return scanForOperators(m, parentField, depth)
	}

	if len(inds) == 0 {
		return nil, ""
	}
	return inds, sample
}

func asArray(v any) (bson.A, bool) {
	switch t := v.(type) {
	case bson.A:
		return t, true
	case []any:
		return bson.A(t), true
	default:
		return nil, false
	}
}

func asDocM2(v any) (bson.M, bool) {
	switch t := v.(type) {
	case bson.M:
		return t, true
	case map[string]any:
		return bson.M(t), true
	default:
		return nil, false
	}
}

func trimSampleNoSQLi(s string) string {

	s = strings.TrimSpace(s)
	if len(s) > 180 {
		s = s[:180] + "…"
	}
	return s
}

func mergeSetNoSQLi(dst map[string]struct{}, src map[string]struct{}) {
	for k := range src {
		dst[k] = struct{}{}
	}
}

func setToSortedSliceNoSQLi(m map[string]struct{}) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
