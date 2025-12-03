package main

import (
	"regexp"
	"strings"

	"go.mongodb.org/mongo-driver/bson"
)

func DetectCVE20131892(cmd string, cmdDoc bson.M) (bool, []string, string) {
	ind := make([]string, 0, 6)

	jsCtx := false
	if hasKeyDeep(cmdDoc, "$where") {
		jsCtx = true
		ind = append(ind, "use_$where")
	}

	if strings.EqualFold(cmd, "eval") || hasKeyDeep(cmdDoc, "$eval") || hasKeyDeep(cmdDoc, "eval") {
		jsCtx = true
		ind = append(ind, "use_eval")
	}

	foundNative, nativeSample := findStringDeep(cmdDoc, func(s string) bool {
		ls := strings.ToLower(s)
		return strings.Contains(ls, "nativehelper") ||
			strings.Contains(ls, "nativehelper.apply") ||
			strings.Contains(ls, "nativehelper.call")
	})
	if foundNative {
		ind = append(ind, "keyword:nativeHelper")
	}

	foundAddr, _ := findStringDeep(cmdDoc, func(s string) bool {
		return memAddrLike(s)
	})
	if foundAddr {
		ind = append(ind, "address_like:0x...")
	}

	if jsCtx && foundNative {
		sample := trimSampleCVE(nativeSample)
		return true, ind, sample
	}
	return false, nil, ""
}

func hasKeyDeep(v any, key string) bool {
	switch t := v.(type) {
	case bson.M:
		for k, vv := range t {
			if strings.EqualFold(k, key) {
				return true
			}
			if hasKeyDeep(vv, key) {
				return true
			}
		}
	case bson.A:
		for _, it := range t {
			if hasKeyDeep(it, key) {
				return true
			}
		}
	}
	return false
}

func findStringDeep(v any, pred func(string) bool) (bool, string) {
	switch t := v.(type) {
	case string:
		if pred(t) {
			return true, t
		}
	case bson.M:
		for _, vv := range t {
			if ok, s := findStringDeep(vv, pred); ok {
				return true, s
			}
		}
	case bson.A:
		for _, it := range t {
			if ok, s := findStringDeep(it, pred); ok {
				return true, s
			}
		}
	}
	return false, ""
}

var reAddr = regexp.MustCompile(`(?i)\b0x[0-9a-f]{6,16}\b`)

func memAddrLike(s string) bool {
	return reAddr.MatchString(s)
}

func trimSampleCVE(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > 180 {
		return s[:180] + "…"
	}
	return s
}
