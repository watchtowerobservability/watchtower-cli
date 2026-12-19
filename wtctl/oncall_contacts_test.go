package main

import (
	"reflect"
	"testing"
)

func TestWhoRowsFiltersAndJoins(t *testing.T) {
	rows := []map[string]any{
		{"policy": "Crossly on-call", "user": "Ana", "reachable": false, "via": []any{}, "disabled": []any{"contact:email rcv_1"}},
		{"policy": "other", "user": "Bo", "reachable": true, "via": []any{"email", "sms"}, "disabled": []any{}},
	}
	got := whoRows(rows, "Crossly on-call")
	want := []map[string]any{{"policy": "Crossly on-call", "user": "Ana", "reachable": false, "via": "-", "disabled": "contact:email rcv_1"}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v", got)
	}
	if all := whoRows(rows, ""); len(all) != 2 || all[1]["via"] != "email, sms" {
		t.Fatalf("got %v", all)
	}
	if rows[0]["via"] == "-" {
		t.Fatal("input rows were modified")
	}
}
