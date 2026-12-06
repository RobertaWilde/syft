package directoryclassification

import "sync"

// Table is the append-only directory decision ledger. It is safe for concurrent
// collectors and policy writers? Policy is owned by Classifier; Table records
// immutable row snapshots.
type Table struct {
	mu    sync.RWMutex
	rows  []Record
	stats Stats
}

// NewTable creates an empty classification table.
func NewTable() *Table {
	return &Table{
		stats: Stats{ByType: make(map[Type]int)},
	}
}

// Add appends a copied record and updates aggregate statistics.
func (t *Table) Add(record Record) {
	if t == nil {
		return
	}
	record = cloneRecord(record)

	t.mu.Lock()
	defer t.mu.Unlock()
	t.rows = append(t.rows, record)
	t.stats.Total++
	if record.Included {
		t.stats.Included++
	} else {
		t.stats.Excluded++
	}
	if record.Symlink {
		t.stats.SymlinkCount++
	}
	if len(record.Types) > 1 {
		t.stats.MultiType++
	}
	for _, typ := range record.Types {
		if t.stats.ByType == nil {
			t.stats.ByType = make(map[Type]int)
		}
		t.stats.ByType[typ]++
	}
}

// Rows returns a defensive copy of all records in collection order.
func (t *Table) Rows() []Record {
	if t == nil {
		return nil
	}
	t.mu.RLock()
	defer t.mu.RUnlock()
	out := make([]Record, len(t.rows))
	for i, row := range t.rows {
		out[i] = cloneRecord(row)
	}
	return out
}

// Len returns the number of rows.
func (t *Table) Len() int {
	if t == nil {
		return 0
	}
	t.mu.RLock()
	defer t.mu.RUnlock()
	return len(t.rows)
}

// Stats returns a copy of aggregate statistics.
func (t *Table) Stats() Stats {
	if t == nil {
		return Stats{}
	}
	t.mu.RLock()
	defer t.mu.RUnlock()
	stats := t.stats
	stats.ByType = make(map[Type]int, len(t.stats.ByType))
	for typ, count := range t.stats.ByType {
		stats.ByType[typ] = count
	}
	return stats
}

func cloneRecord(record Record) Record {
	record.Types = append([]Type(nil), record.Types...)
	record.Reasons = append([]Reason(nil), record.Reasons...)
	return record
}
