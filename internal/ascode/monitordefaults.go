package ascode

// monitorDefaultsKind is F2 `kind: MonitorDefaults`: settings for heartbeat monitors picked by a
// selector (spec: {match: {name?, nameGlob?, managedBy?, service?}, set: {...}, overrides?}).
// PUT monitor-defaults/{name} creates or replaces it and the server applies it to existing and
// future matching monitors; `matched` (how many it picks now) is read-only. Applied after Monitor
// so monitors in the same manifest exist first; `set.notify.receiver` names a Receiver.
var monitorDefaultsKind = &Kind{Name: "MonitorDefaults", Path: "monitor-defaults", ByName: true, NoBodyName: true,
	ExportOmit: []string{"matched"},
	Refs: []Ref{
		{From: "set.notify.receiver", Kind: "Receiver"},
		{From: "overrides[].set.notify.receiver", Kind: "Receiver"},
	}}
