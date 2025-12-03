package main

import (
	"regexp"
	"sort"
	"strings"

	"go.mongodb.org/mongo-driver/bson"
)

type RansomHit struct {
	Coll       string
	Indicators []string
	Sample     string
}

var (
	reBTCAmount = regexp.MustCompile(`(?i)\b\d+(\.\d+)?\s*btc\b`)
	reBTCAddr1  = regexp.MustCompile(`\b[13][a-km-zA-HJ-NP-Z1-9]{25,34}\b`)
	reBTCAddr2  = regexp.MustCompile(`(?i)\bbc1[ac-hj-np-z02-9]{11,71}\b`)
	reWalletKws = regexp.MustCompile(`(?i)\b(btc|bitcoin|wallet|address|crypto)\b`)
)

var ransomNameTokens = []string{
	"readme", "read_me", "please_read", "warning", "recover", "restore",
	"readme_mongodb", "readme_mongo", "mongodb_readme", "read_this",
}

var ransomPhrases = []string{
	"send", "btc", "bitcoin", "wallet", "address",
	"your database is backed up", "database is backed up",
	"recover your data", "recover data", "restore your data",
	"pay", "payment", "ransom",
}

func DetectRansom(cmd string, cmdDoc bson.M) (RansomHit, bool) {
	c := strings.ToLower(cmd)

	switch c {
	case "insert":
		return detectRansomInInsert(cmdDoc)
	case "update", "updatemany":
		return detectRansomInUpdate(cmdDoc)
	default:
		return RansomHit{}, false
	}
}

func detectRansomInInsert(cmdDoc bson.M) (RansomHit, bool) {
	coll, _ := cmdDoc["insert"].(string)

	inds := make(map[string]struct{})
	sample := ""

	if isSuspiciousName(coll) {
		inds["suspicious_collection_name"] = struct{}{}
	}

	docs, ok := cmdDoc["documents"].(bson.A)
	if !ok {
		if arr, ok2 := cmdDoc["documents"].([]any); ok2 {
			docs = bson.A(arr)
			ok = true
		}
	}
	if !ok {
		return RansomHit{}, false
	}

	for _, d := range docs {
		hit, s := scanAnyForRansom(d, 0)
		if len(hit) > 0 {
			for k := range hit {
				inds[k] = struct{}{}
			}
			if sample == "" && s != "" {
				sample = s
			}
		}
	}

	if len(inds) == 0 {
		return RansomHit{}, false
	}

	out := RansomHit{
		Coll:       coll,
		Indicators: setToSortedSlice(inds),
		Sample:     sample,
	}
	return out, true
}

func detectRansomInUpdate(cmdDoc bson.M) (RansomHit, bool) {
	coll, _ := cmdDoc["update"].(string)

	inds := make(map[string]struct{})
	sample := ""

	if isSuspiciousName(coll) {
		inds["suspicious_collection_name"] = struct{}{}
	}

	updates, ok := cmdDoc["updates"].(bson.A)
	if !ok {
		if arr, ok2 := cmdDoc["updates"].([]any); ok2 {
			updates = bson.A(arr)
			ok = true
		}
	}
	if !ok {
		return RansomHit{}, false
	}

	for _, u := range updates {
		um, ok := asDocM(u)
		if !ok {
			continue
		}
		if upd, ok := um["u"]; ok {
			hit, s := scanAnyForRansom(upd, 0)
			if len(hit) > 0 {
				for k := range hit {
					inds[k] = struct{}{}
				}
				if sample == "" && s != "" {
					sample = s
				}
			}
		}
	}

	if len(inds) == 0 {
		return RansomHit{}, false
	}

	out := RansomHit{
		Coll:       coll,
		Indicators: setToSortedSlice(inds),
		Sample:     sample,
	}
	return out, true
}

func isSuspiciousName(name string) bool {
	n := strings.ToLower(strings.TrimSpace(name))
	if n == "" {
		return false
	}

	n2 := strings.NewReplacer("-", "_", ".", "_", " ", "_").Replace(n)

	for _, tok := range ransomNameTokens {
		if strings.Contains(n2, tok) {
			return true
		}
	}
	return false
}

func scanAnyForRansom(v any, depth int) (map[string]struct{}, string) {
	if depth > 6 || v == nil {
		return nil, ""
	}

	inds := make(map[string]struct{})
	sample := ""

	switch t := v.(type) {
	case string:
		addIndicatorsFromString(inds, t)
		if len(inds) > 0 {
			sample = trimSample(t)
		}

	case bson.M:
		for k, vv := range t {
			addIndicatorsFromString(inds, k)
			h, s := scanAnyForRansom(vv, depth+1)
			mergeSet(inds, h)
			if sample == "" && s != "" {
				sample = s
			}
		}

	case map[string]any:
		for k, vv := range t {
			addIndicatorsFromString(inds, k)
			h, s := scanAnyForRansom(vv, depth+1)
			mergeSet(inds, h)
			if sample == "" && s != "" {
				sample = s
			}
		}

	case bson.A:
		for _, it := range t {
			h, s := scanAnyForRansom(it, depth+1)
			mergeSet(inds, h)
			if sample == "" && s != "" {
				sample = s
			}
		}

	case []any:
		for _, it := range t {
			h, s := scanAnyForRansom(it, depth+1)
			mergeSet(inds, h)
			if sample == "" && s != "" {
				sample = s
			}
		}

	case bson.D:
		for _, e := range t {
			addIndicatorsFromString(inds, e.Key)
			h, s := scanAnyForRansom(e.Value, depth+1)
			mergeSet(inds, h)
			if sample == "" && s != "" {
				sample = s
			}
		}
	}

	if len(inds) == 0 {
		return nil, ""
	}
	return inds, sample
}

func addIndicatorsFromString(inds map[string]struct{}, s string) {
	ls := strings.ToLower(s)

	for _, p := range ransomPhrases {
		if strings.Contains(ls, p) {
			inds["keyword:"+p] = struct{}{}
		}
	}

	if reBTCAmount.FindStringIndex(ls) != nil {
		inds["btc_amount"] = struct{}{}
	}

	if reBTCAddr1.FindStringIndex(s) != nil || reBTCAddr2.FindStringIndex(s) != nil {
		inds["btc_address"] = struct{}{}
	}

	if reWalletKws.FindStringIndex(ls) != nil {
		inds["crypto_keywords"] = struct{}{}
	}
}

func trimSample(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > 180 {
		s = s[:180] + "…"
	}
	return s
}

func mergeSet(dst map[string]struct{}, src map[string]struct{}) {
	for k := range src {
		dst[k] = struct{}{}
	}
}

func setToSortedSlice(m map[string]struct{}) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func asDocM(v any) (bson.M, bool) {
	switch t := v.(type) {
	case bson.M:
		return t, true
	case map[string]any:
		return bson.M(t), true
	default:
		return nil, false
	}
}
