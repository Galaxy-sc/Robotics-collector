package main

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	nvdURL       = "https://services.nvd.nist.gov/rest/json/cves/2.0"
	kevURL       = "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json"
	csafBase     = "https://raw.githubusercontent.com/cisagov/CSAF/develop/csaf_files/OT/white/"
	osvURL       = "https://api.osv.dev/v1/query"
	exploitDBURL = "https://gitlab.com/exploit-database/exploitdb/-/raw/main/files_exploits.csv"
)

func githubHeaders() map[string]string {
	h := map[string]string{"Accept": "application/vnd.github+json"}
	if tok := os.Getenv("GITHUB_TOKEN"); tok != "" {
		h["Authorization"] = "Bearer " + tok
	}
	return h
}

var nextLinkRe = regexp.MustCompile(`<([^>]+)>;\s*rel="next"`)

// githubPages follows Link headers, up to maxPages.
func githubPages[T any](ctx context.Context, f *Fetcher, u string, maxPages int) ([]T, error) {
	var out []T
	for page := 0; u != "" && page < maxPages; page++ {
		var batch []T
		hdr, err := f.GetJSON(ctx, u, githubHeaders(), &batch)
		if err != nil {
			return out, err
		}
		out = append(out, batch...)
		u = ""
		if m := nextLinkRe.FindStringSubmatch(hdr.Get("Link")); m != nil {
			u = m[1]
		}
	}
	if u != "" {
		fmt.Printf("  [note] GitHub results truncated after %d pages; use a shorter -days\n", maxPages)
	}
	return out, nil
}

type nvdResponse struct {
	TotalResults    int `json:"totalResults"`
	Vulnerabilities []struct {
		CVE struct {
			ID           string `json:"id"`
			Published    string `json:"published"`
			Descriptions []struct {
				Lang  string `json:"lang"`
				Value string `json:"value"`
			} `json:"descriptions"`
			Metrics    map[string]json.RawMessage `json:"metrics"`
			Weaknesses []struct {
				Description []struct {
					Value string `json:"value"`
				} `json:"description"`
			} `json:"weaknesses"`
			Configurations []struct {
				Nodes []struct {
					CPEMatch []struct {
						Criteria string `json:"criteria"`
					} `json:"cpeMatch"`
				} `json:"nodes"`
			} `json:"configurations"`
			References []struct {
				URL  string   `json:"url"`
				Tags []string `json:"tags"`
			} `json:"references"`
		} `json:"cve"`
	} `json:"vulnerabilities"`
}

func collectNVD(ctx context.Context, env *Env) ([]Candidate, error) {
	type query struct {
		kw, id     string // a keyword search, or one CVE that must always be collected
		start, end time.Time
	}
	// The API accepts at most 120 days per request.
	var queries []query
	// Listed CVEs come first: they are fetched whatever their age.
	for _, id := range env.Cfg.NVDCVEIDs {
		queries = append(queries, query{id: id})
	}
	full := env.full()
	if full {
		// Without dates NVD searches every year, in one request per keyword.
		for _, kw := range env.Cfg.NVDKeywords {
			queries = append(queries, query{kw: kw})
		}
	}
	for end := env.End; !full && end.After(env.Start); {
		start := end.AddDate(0, 0, -115)
		if start.Before(env.Start) {
			start = env.Start
		}
		for _, kw := range env.Cfg.NVDKeywords {
			queries = append(queries, query{kw: kw, start: start, end: end})
		}
		end = start
	}
	headers := map[string]string{"apiKey": os.Getenv("NVD_API_KEY")}
	seen := map[string]bool{}
	const layout = "2006-01-02T15:04:05.000"

	return each(ctx, queries, func(q query) ([]Candidate, error) {
		var out []Candidate
		for index := 0; ; {
			v := url.Values{
				"keywordSearch":  {q.kw},
				"resultsPerPage": {"2000"},
				"startIndex":     {strconv.Itoa(index)},
			}
			if !q.start.IsZero() {
				v.Set("lastModStartDate", q.start.Format(layout))
				v.Set("lastModEndDate", q.end.Format(layout))
			}
			if q.id != "" {
				v = url.Values{"cveId": {q.id}}
			}
			var page nvdResponse
			if _, err := env.F.GetJSON(ctx, nvdURL+"?"+v.Encode(), headers, &page); err != nil {
				return out, err
			}
			for _, w := range page.Vulnerabilities {
				cve := w.CVE
				if seen[cve.ID] {
					continue
				}
				if full && q.id == "" && !inWindow(cve.Published, env.Start) {
					continue
				}
				seen[cve.ID] = true
				item := EvidenceItem{
					ID: "nvd:" + cve.ID, CVEID: cve.ID, Source: "nvd", ItemType: "cve",
					URL:       "https://nvd.nist.gov/vuln/detail/" + cve.ID,
					Published: day(cve.Published),
				}
				for _, d := range cve.Descriptions {
					if d.Lang == "en" {
						item.Summary = d.Value
						break
					}
				}
				item.Title = cve.ID + ": " + headline(item.Summary)
				for _, key := range []string{"cvssMetricV31", "cvssMetricV40", "cvssMetricV30", "cvssMetricV2"} {
					var metrics []struct {
						CVSSData struct {
							BaseScore    float64 `json:"baseScore"`
							VectorString string  `json:"vectorString"`
						} `json:"cvssData"`
					}
					if json.Unmarshal(cve.Metrics[key], &metrics) == nil && len(metrics) > 0 {
						item.CVSSScore = metrics[0].CVSSData.BaseScore
						item.CVSSVector = metrics[0].CVSSData.VectorString
						break
					}
				}
				for _, weak := range cve.Weaknesses {
					for _, d := range weak.Description {
						if strings.HasPrefix(d.Value, "CWE-") {
							item.CWEs = append(item.CWEs, d.Value)
						}
					}
				}
				var cpes []string
				for _, cfg := range cve.Configurations {
					for _, n := range cfg.Nodes {
						for _, m := range n.CPEMatch {
							cpes = append(cpes, m.Criteria)
						}
					}
				}
				for _, ref := range cve.References {
					if slices.Contains(ref.Tags, "Exploit") {
						item.HasPoC = true
						item.Exploits = append(item.Exploits, ref.URL)
					}
				}
				out = append(out, Candidate{Item: item, CPEs: cpes, Trusted: q.id != ""})
			}
			index += len(page.Vulnerabilities)
			if len(page.Vulnerabilities) == 0 || index >= page.TotalResults {
				return out, nil
			}
		}
	})
}

// collectKEV returns the whole catalogue: older entries still mark CVEs already in the database.
func collectKEV(ctx context.Context, env *Env) ([]Candidate, error) {
	var doc struct {
		Vulnerabilities []struct {
			CVEID            string   `json:"cveID"`
			VendorProject    string   `json:"vendorProject"`
			Product          string   `json:"product"`
			Name             string   `json:"vulnerabilityName"`
			DateAdded        string   `json:"dateAdded"`
			ShortDescription string   `json:"shortDescription"`
			CWEs             []string `json:"cwes"`
		} `json:"vulnerabilities"`
	}
	if _, err := env.F.GetJSON(ctx, kevURL, nil, &doc); err != nil {
		return nil, err
	}
	var out []Candidate
	for _, v := range doc.Vulnerabilities {
		out = append(out, Candidate{Item: EvidenceItem{
			ID: "kev:" + v.CVEID, CVEID: v.CVEID, Source: "kev", ItemType: "vuln",
			Title:     v.CVEID + ": " + v.Name,
			Summary:   v.VendorProject + " " + v.Product + ". " + v.ShortDescription,
			URL:       "https://nvd.nist.gov/vuln/detail/" + v.CVEID,
			Published: v.DateAdded, CWEs: v.CWEs, KnownExploited: true,
		}})
	}
	return out, nil
}

type csafDoc struct {
	Document struct {
		Title    string `json:"title"`
		Tracking struct {
			ID      string `json:"id"`
			Initial string `json:"initial_release_date"`
		} `json:"tracking"`
		Notes []struct {
			Text string `json:"text"`
		} `json:"notes"`
		References []struct {
			URL string `json:"url"`
		} `json:"references"`
	} `json:"document"`
	Vulnerabilities []struct {
		CVE string `json:"cve"`
		CWE struct {
			ID string `json:"id"`
		} `json:"cwe"`
		Notes []struct {
			Text string `json:"text"`
		} `json:"notes"`
		Scores []struct {
			V3 struct {
				Score  float64 `json:"baseScore"`
				Vector string  `json:"vectorString"`
			} `json:"cvss_v3"`
		} `json:"scores"`
	} `json:"vulnerabilities"`
}

// Legal and boilerplate notes would dominate the classifier text.
func csafItem(d csafDoc) EvidenceItem {
	id := d.Document.Tracking.ID
	item := EvidenceItem{
		ID: "cisa:" + id, Source: "cisa", ItemType: "advisory",
		Title: id + ": " + d.Document.Title, Published: day(d.Document.Tracking.Initial),
		URL: "https://www.cisa.gov/news-events/ics-advisories/" + strings.ToLower(id),
	}
	var text []string
	for _, v := range d.Vulnerabilities {
		if item.CVEID == "" {
			item.CVEID = v.CVE
		}
		if v.CWE.ID != "" {
			item.CWEs = append(item.CWEs, v.CWE.ID)
		}
		for _, n := range v.Notes {
			text = append(text, n.Text)
		}
		for _, s := range v.Scores {
			if s.V3.Score > item.CVSSScore {
				item.CVSSScore, item.CVSSVector = s.V3.Score, s.V3.Vector
			}
		}
	}
	item.Summary = strings.Join(text, " ")
	return item
}

func collectCISA(ctx context.Context, env *Env) ([]Candidate, error) {
	body, _, err := env.F.Do(ctx, http.MethodGet, csafBase+"changes.csv", nil, nil)
	if err != nil {
		return nil, err
	}
	rows, err := csv.NewReader(strings.NewReader(string(body))).ReadAll()
	if err != nil {
		return nil, err
	}
	var paths []string
	for _, r := range rows {
		if len(r) >= 2 && inWindow(r[1], env.Start) {
			paths = append(paths, r[0])
		}
	}
	return each(ctx, paths, func(p string) ([]Candidate, error) {
		var d csafDoc
		if _, err := env.F.GetJSON(ctx, csafBase+p, nil, &d); err != nil {
			return nil, err
		}
		return []Candidate{{Item: csafItem(d)}}, nil
	})
}

type ghAdvisory struct {
	GHSAID      string `json:"ghsa_id"`
	CVEID       string `json:"cve_id"`
	Summary     string `json:"summary"`
	Description string `json:"description"`
	HTMLURL     string `json:"html_url"`
	PublishedAt string `json:"published_at"`
	UpdatedAt   string `json:"updated_at"`
	CVSS        struct {
		Score  float64 `json:"score"`
		Vector string  `json:"vector_string"`
	} `json:"cvss"`
	CWEs []struct {
		ID string `json:"cwe_id"`
	} `json:"cwes"`
	Vulnerabilities []struct {
		Package struct {
			Name string `json:"name"`
		} `json:"package"`
	} `json:"vulnerabilities"`
}

func ghCandidate(a ghAdvisory, prefix string, trusted bool) Candidate {
	var pkgs []string
	for _, v := range a.Vulnerabilities {
		pkgs = append(pkgs, v.Package.Name)
	}
	item := EvidenceItem{
		ID: "ghsa:" + a.GHSAID, CVEID: a.CVEID, Source: "ghsa", ItemType: "vuln",
		Title:   prefix + a.Summary,
		Summary: strings.Join(pkgs, " ") + ". " + a.Description,
		URL:     a.HTMLURL, Published: day(a.PublishedAt),
		CVSSScore: a.CVSS.Score, CVSSVector: a.CVSS.Vector,
	}
	for _, c := range a.CWEs {
		item.CWEs = append(item.CWEs, c.ID)
	}
	return Candidate{Item: item, Trusted: trusted}
}

func collectGHSA(ctx context.Context, env *Env) ([]Candidate, error) {
	since := url.QueryEscape(">=" + env.Start.Format("2006-01-02"))
	base := "https://api.github.com/advisories?per_page=100&modified=" + since
	type query struct {
		url     string
		trusted bool
		pages   int
	}
	var queries []query
	// Package query first: the first copy of an advisory wins, and it is the trusted one.
	if len(env.Cfg.GitHubAdvisoryPackages) > 0 {
		queries = append(queries, query{base + "&affects=" + url.QueryEscape(strings.Join(env.Cfg.GitHubAdvisoryPackages, ",")), true, 5})
	}
	// Then every recent advisory, filtered by the classifier. Anonymous users get 60 requests an hour.
	sweep := 30
	if os.Getenv("GITHUB_TOKEN") == "" {
		sweep = 10
	}
	queries = append(queries, query{base, false, sweep})
	return each(ctx, queries, func(q query) ([]Candidate, error) {
		list, err := githubPages[ghAdvisory](ctx, env.F, q.url, q.pages)
		var out []Candidate
		for _, a := range list {
			out = append(out, ghCandidate(a, "", q.trusted))
		}
		return out, err
	})
}

// collectRepoAdvisories covers advisories published by robotics projects themselves.
func collectRepoAdvisories(ctx context.Context, env *Env) ([]Candidate, error) {
	return each(ctx, env.Cfg.GitHubWatchRepos, func(repo string) ([]Candidate, error) {
		list, err := githubPages[ghAdvisory](ctx, env.F, "https://api.github.com/repos/"+repo+"/security-advisories?per_page=100", env.pages(3))
		var out []Candidate
		for _, a := range list {
			if inWindow(a.UpdatedAt, env.Start) {
				out = append(out, ghCandidate(a, repo+": ", true))
			}
		}
		return out, err
	})
}

func collectOSV(ctx context.Context, env *Env) ([]Candidate, error) {
	return each(ctx, env.Cfg.OSVPackages, func(p OSVPackage) ([]Candidate, error) {
		var out []Candidate
		token := ""
		for {
			query := map[string]any{"package": p}
			if token != "" {
				query["page_token"] = token
			}
			payload, err := json.Marshal(query)
			if err != nil {
				return out, err
			}
			body, _, err := env.F.Do(ctx, http.MethodPost, osvURL, payload, map[string]string{"Content-Type": "application/json"})
			if err != nil {
				return out, err
			}
			var res struct {
				Vulns []struct {
					ID        string   `json:"id"`
					Aliases   []string `json:"aliases"`
					Summary   string   `json:"summary"`
					Details   string   `json:"details"`
					Published string   `json:"published"`
					Modified  string   `json:"modified"`
				} `json:"vulns"`
				Next string `json:"next_page_token"`
			}
			if err := json.Unmarshal(body, &res); err != nil {
				return out, err
			}
			for _, v := range res.Vulns {
				if !inWindow(v.Modified, env.Start) {
					continue
				}
				id := "osv:" + v.ID
				if strings.HasPrefix(v.ID, "GHSA-") {
					id = "ghsa:" + v.ID
				}
				out = append(out, Candidate{Trusted: true, Item: EvidenceItem{
					ID: id, CVEID: extractCVE(v.ID + " " + strings.Join(v.Aliases, " ")),
					Source: "osv", ItemType: "vuln",
					Title:   p.Name + ": " + headline(v.Summary+" "+v.Details),
					Summary: v.Details, URL: "https://osv.dev/vulnerability/" + v.ID,
					Published: day(v.Published),
				}})
			}
			if token = res.Next; token == "" {
				return out, nil
			}
		}
	})
}

func collectExploitDB(ctx context.Context, env *Env) ([]Candidate, error) {
	body, _, err := env.F.Do(ctx, http.MethodGet, exploitDBURL, nil, nil)
	if err != nil {
		return nil, err
	}
	return parseExploitDB(string(body), env.ExploitStart)
}

func parseExploitDB(data string, start time.Time) ([]Candidate, error) {
	r := csv.NewReader(strings.NewReader(data))
	r.FieldsPerRecord = -1
	rows, err := r.ReadAll()
	if err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		return nil, fmt.Errorf("exploit-db: empty file")
	}
	col := map[string]int{}
	for i, name := range rows[0] {
		col[name] = i
	}
	for _, need := range []string{"id", "description", "date_published", "codes"} {
		if _, ok := col[need]; !ok {
			return nil, fmt.Errorf("exploit-db: column %q missing", need)
		}
	}
	var out []Candidate
	for _, row := range rows[1:] {
		if len(row) != len(rows[0]) || !inWindow(row[col["date_published"]], start) {
			continue
		}
		id := row[col["id"]]
		out = append(out, Candidate{CVEs: allCVEs(row[col["codes"]]), Item: EvidenceItem{
			ID: "exploit-db:" + id, CVEID: extractCVE(row[col["codes"]]),
			Source: "exploit-db", ItemType: "exploit", HasPoC: true,
			Title: row[col["description"]], Published: row[col["date_published"]],
			URL: "https://www.exploit-db.com/exploits/" + id,
		}})
	}
	return out, nil
}

var (
	rvdTypeRe    = regexp.MustCompile(`(?i)["']?type["']?\s*:\s*["']?([a-z]+)`)
	rvdVulnTitle  = regexp.MustCompile(`(?i)\b(vulnerab\w*|injection|bypass|overflow|use[- ]after[- ]free|xss|cross[- ]site|csrf|denial[- ]of[- ]service|\bdos\b|privilege escalation|path traversal|arbitrary (code|command|file)|remote code execution|\brce\b|backdoor|hard[- ]?coded|default (password|credential)|unauthenticated|insecure|cleartext|unencrypted|spoof\w*|hijack\w*|tamper\w*|exposed|open port|shell console|weak authentication|unrestricted|security|authentication|authorization|cryptograph\w*|encryption|credential|password|access control)\b`)
)

// rvdVulnerability drops RVD tracker noise: code-scanning bugs/weaknesses, tests and demos.
// RVD issue bodies carry a YAML block with a type field; old issues may only have a title.
func rvdVulnerability(title, body string) bool {
	if extractCVE(title + " " + body) != "" {
		return true
	}
	if m := rvdTypeRe.FindStringSubmatch(body); m != nil {
		switch strings.ToLower(m[1]) {
		case "vulnerability", "vulnerabilities", "vulnerabitity", "exposure":
			return true
		case "weakness":
			return rvdVulnTitle.MatchString(title)
		default: // bug: code-scanning and static-analysis noise
			return false
		}
	}
	switch strings.ToLower(strings.TrimSpace(title)) {
	case "", "test", "demo", "demo issue", "readme":
		return false
	}
	return rvdVulnTitle.MatchString(title)
}

// collectRVD reads the Robot Vulnerability Database issue tracker.
func collectRVD(ctx context.Context, env *Env) ([]Candidate, error) {
	type issue struct {
		Number      int             `json:"number"`
		Title       string          `json:"title"`
		Body        string          `json:"body"`
		HTMLURL     string          `json:"html_url"`
		CreatedAt   string          `json:"created_at"`
		PullRequest json.RawMessage `json:"pull_request"`
	}
	issues, err := githubPages[issue](ctx, env.F, fmt.Sprintf(
		"https://api.github.com/repos/aliasrobotics/RVD/issues?state=all&since=%s&per_page=100",
		env.Start.Format(time.RFC3339)), env.pages(10))
	var out []Candidate
	for _, i := range issues {
		if len(i.PullRequest) > 0 || !rvdVulnerability(i.Title, i.Body) {
			continue
		}
		out = append(out, Candidate{Trusted: true, Item: EvidenceItem{
			ID: fmt.Sprintf("rvd:%d", i.Number), CVEID: extractCVE(i.Title + " " + i.Body),
			Source: "rvd", ItemType: "vuln", Title: i.Title, Summary: i.Body,
			URL: i.HTMLURL, Published: day(i.CreatedAt),
		}})
	}
	return out, err
}
