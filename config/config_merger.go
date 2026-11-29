/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package config

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/daeuniverse/dae/common"
	"github.com/daeuniverse/dae/pkg/config_parser"
)

var (
	ErrCircularInclude = fmt.Errorf("circular include is not allowed")
)

type Merger struct {
	entry             string
	entryDir          string
	entryToSectionMap map[string]map[string][]*config_parser.Item
	// visiting holds the files on the current DFS path; it detects real
	// cycles without rejecting a shared file included by two siblings
	// (a diamond), which entryToSectionMap alone used to misreport.
	visiting map[string]bool
	// path mirrors visiting in order so the cycle error names the real chain.
	path []string
	// merged marks files whose sections were already merged into a father;
	// a shared file contributes its items exactly once, so a diamond does
	// not duplicate them.
	merged map[string]bool
	// overrides maps absolute cleaned paths to replacement bytes. An override
	// only replaces the bytes read for a file that already exists on disk.
	overrides        map[string][]byte
	newSourcePath    string
	newSourceContent []byte
	// origins records, per section name, every file-level occurrence parsed
	// during Merge. It is used by the managed-layout gate.
	origins map[string][]SectionOrigin
}

// SectionOrigin is one occurrence of a section in a parsed file.
type SectionOrigin struct {
	File      string
	StartLine int
	EndLine   int
}

func NewMerger(entry string) *Merger {
	return &Merger{
		entry:             entry,
		entryDir:          filepath.Dir(entry),
		entryToSectionMap: map[string]map[string][]*config_parser.Item{},
		visiting:          map[string]bool{},
		merged:            map[string]bool{},
		origins:           map[string][]SectionOrigin{},
	}
}

// NewMergerWithOverrides behaves like NewMerger, but reads the files whose
// paths appear in overrides from the given bytes instead of disk. Resolution,
// the permission check and parsing are unchanged.
func NewMergerWithOverrides(entry string, overrides map[string][]byte) *Merger {
	m := NewMerger(entry)
	if len(overrides) > 0 {
		m.overrides = make(map[string][]byte, len(overrides))
		for p, b := range overrides {
			m.overrides[absCleanPath(p)] = b
		}
	}
	return m
}

// NewMergerWithNewSource validates a prospective source at its final path. The
// caller owns filesystem admission and must ensure that path does not exist.
// The source can enter the candidate only through an actual include pattern.
func NewMergerWithNewSource(entry, path string, content []byte) *Merger {
	m := NewMerger(entry)
	m.newSourcePath = absCleanPath(path)
	m.newSourceContent = content
	return m
}

func absCleanPath(p string) string {
	abs, err := filepath.Abs(p)
	if err != nil {
		return filepath.Clean(p)
	}
	return abs
}

func (m *Merger) Merge() (sections []*config_parser.Section, entries []string, err error) {
	err = m.dfsMerge(m.entry, "")
	if err != nil {
		return nil, nil, err
	}
	entries = make([]string, 0, len(m.entryToSectionMap))
	for entry := range m.entryToSectionMap {
		entries = append(entries, entry)
	}
	return m.convertMapToSections(m.entryToSectionMap[m.entry]), entries, nil
}

// MergeWithOrigins behaves like Merge and additionally returns, per section
// name, the files and line ranges the section was parsed from.
func (m *Merger) MergeWithOrigins() (sections []*config_parser.Section, origins map[string][]SectionOrigin, err error) {
	sections, _, origins, err = m.MergeWithSourcesAndOrigins()
	return
}

// MergeWithSourcesAndOrigins returns the reached paths along with the section origins.
func (m *Merger) MergeWithSourcesAndOrigins() ([]*config_parser.Section, []string, map[string][]SectionOrigin, error) {
	sections, entries, err := m.Merge()
	if err != nil {
		return nil, nil, nil, err
	}
	return sections, entries, m.origins, nil
}

func (m *Merger) readEntry(entry string) (err error) {
	// Already parsed on an earlier branch (e.g. a shared include): reuse it.
	if _, exist := m.entryToSectionMap[entry]; exist {
		return nil
	}
	// Check filename
	if !strings.HasSuffix(entry, ".dae") {
		return fmt.Errorf("invalid config filename %v: must has suffix .dae", entry)
	}
	// Check file path security.
	if err = common.EnsureFileInSubDir(entry, m.entryDir); err != nil {
		return fmt.Errorf("failed in checking path of config file %v: %w", entry, err)
	}
	if m.newSourcePath != "" && absCleanPath(entry) == m.newSourcePath {
		return m.parseEntry(entry, m.newSourceContent)
	}
	f, err := os.Open(entry)
	if err != nil {
		return fmt.Errorf("failed to read config file %v: %w", entry, err)
	}
	defer func() { _ = f.Close() }()
	// Check file access.
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	if fi.IsDir() {
		return fmt.Errorf("cannot include a directory: %v", entry)
	}
	if fi.Mode()&0037 > 0 {
		return fmt.Errorf("permissions %04o for '%v' are too open; requires the file is NOT writable by the same group and NOT accessible by others; suggest 0640 or 0600", fi.Mode()&0777, entry)
	}
	// Read and parse.
	b, overridden := m.overrides[absCleanPath(entry)]
	if !overridden {
		if b, err = io.ReadAll(f); err != nil {
			return err
		}
	}
	return m.parseEntry(entry, b)
}

func (m *Merger) parseEntry(entry string, b []byte) error {
	entrySections, err := config_parser.Parse(string(b))
	if err != nil {
		return fmt.Errorf("failed to parse config file %v:\n%w", entry, err)
	}
	m.entryToSectionMap[entry] = m.convertSectionsToMap(entrySections)
	for _, sec := range entrySections {
		if sec.Name == "routing" || sec.Name == "dns" {
			// Resolve now: the working directory may change before a reader
			// maps an origin back to its file.
			if abs, err := filepath.Abs(entry); err == nil {
				setItemSourceFiles(sec, abs)
			}
		}
		m.origins[sec.Name] = append(m.origins[sec.Name], SectionOrigin{
			File:      entry,
			StartLine: sec.StartLine,
			EndLine:   sec.EndLine,
		})
	}
	return nil
}

func setItemSourceFiles(section *config_parser.Section, entry string) {
	for _, item := range section.Items {
		if child, ok := item.Value.(*config_parser.Section); ok {
			setItemSourceFiles(child, entry)
		} else if item.Source.Line > 0 {
			item.Source.File = entry
		}
	}
}

func (m *Merger) unsqueezeEntries(patternEntries []string) (unsqueezed []string, err error) {
	unsqueezed = make([]string, 0, len(patternEntries))
	for _, pattern := range patternEntries {
		files, err := filepath.Glob(pattern)
		if err != nil {
			return nil, err
		}
		if m.newSourcePath != "" {
			matches, err := filepath.Match(absCleanPath(pattern), m.newSourcePath)
			if err != nil {
				return nil, err
			}
			if matches {
				path := m.newSourcePath
				if !filepath.IsAbs(pattern) {
					path, err = filepath.Rel(absCleanPath("."), path)
					if err != nil {
						return nil, err
					}
				}
				if !slices.Contains(files, path) {
					files = append(files, path)
					slices.Sort(files)
				}
			}
		}
		for _, file := range files {
			// We only support .dae
			if !strings.HasSuffix(file, ".dae") {
				continue
			}
			if m.newSourcePath != "" && absCleanPath(file) == m.newSourcePath {
				unsqueezed = append(unsqueezed, file)
				continue
			}
			fi, err := os.Stat(file)
			if err != nil {
				return nil, err
			}
			if fi.IsDir() {
				continue
			}
			unsqueezed = append(unsqueezed, file)
		}
	}
	if len(unsqueezed) == 0 {
		unsqueezed = nil
	}
	return unsqueezed, nil
}

func (m *Merger) dfsMerge(entry string, fatherEntry string) (err error) {
	// A file already on the current DFS path is a real cycle. A file parsed
	// on a sibling branch is not: readEntry turns it into a cache hit.
	if m.visiting[entry] {
		return fmt.Errorf("%w: %s", ErrCircularInclude, strings.Join(append(m.path, entry), " -> "))
	}
	// Read entry (parse or reuse the cached sections).
	if err = m.readEntry(entry); err != nil {
		return err
	}
	m.visiting[entry] = true
	m.path = append(m.path, entry)
	defer func() {
		delete(m.visiting, entry)
		m.path = m.path[:len(m.path)-1]
	}()
	sectionMap := m.entryToSectionMap[entry]
	// Extract childEntries.
	includes := sectionMap["include"]
	var patterEntries = make([]string, 0, len(includes))
	for _, include := range includes {
		switch v := include.Value.(type) {
		case *config_parser.Param:
			nextEntry := v.String(true, false)
			if filepath.IsAbs(nextEntry) {
				patterEntries = append(patterEntries, nextEntry)
			} else {
				patterEntries = append(patterEntries, filepath.Join(m.entryDir, nextEntry))
			}
		default:
			return fmt.Errorf("unsupported include grammar in %v: %v", entry, include.String(false, false))
		}
	}
	// DFS and merge children recursively.
	childEntries, err := m.unsqueezeEntries(patterEntries)
	if err != nil {
		return err
	}
	for _, nextEntry := range childEntries {
		if err = m.dfsMerge(nextEntry, entry); err != nil {
			return err
		}
	}
	/// Merge into father. Do not need to retrieve sectionMap again because go map is a reference.
	if fatherEntry == "" {
		// We are already on the top.
		return nil
	}
	// A shared include contributes its items once, to the first father that
	// reached it; re-merging into every father would duplicate the items all
	// the way up to the entry.
	if m.merged[entry] {
		return nil
	}
	m.merged[entry] = true
	fatherSectionMap := m.entryToSectionMap[fatherEntry]
	for sec := range sectionMap {
		items := m.mergeItems(fatherSectionMap[sec], sectionMap[sec])
		fatherSectionMap[sec] = items
	}
	return nil
}

func (m *Merger) convertSectionsToMap(sections []*config_parser.Section) (sectionMap map[string][]*config_parser.Item) {
	sectionMap = make(map[string][]*config_parser.Item)
	for _, sec := range sections {
		items, ok := sectionMap[sec.Name]
		if ok {
			sectionMap[sec.Name] = m.mergeItems(items, sec.Items)
		} else {
			sectionMap[sec.Name] = sec.Items
		}
	}
	return sectionMap
}

func (m *Merger) convertMapToSections(sectionMap map[string][]*config_parser.Item) (sections []*config_parser.Section) {
	sections = make([]*config_parser.Section, 0, len(sectionMap))
	for name, items := range sectionMap {
		sections = append(sections, &config_parser.Section{
			Name:  name,
			Items: items,
		})
	}
	return sections
}

func (m *Merger) mergeItems(to, from []*config_parser.Item) (items []*config_parser.Item) {
	items = make([]*config_parser.Item, len(to)+len(from))
	copy(items, to)
	copy(items[len(to):], from)
	return items
}
