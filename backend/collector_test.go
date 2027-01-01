package main

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestClassifier(t *testing.T) {
	keep := []struct{ kind, title, summary string }{
		{"paper", "Adversarial Attacks on Vision-Language-Action Models", ""},
		{"paper", "Jailbreaking LLM-Controlled Robots", ""},
		{"paper", "Backdoors in Embodied Agents", ""},
		{"paper", "Data poisoning of VLAs", ""},
		{"news", "Hackers take over humanoids", ""},
		{"news", "Drones hijacked by GPS spoofing", ""},
		{"paper", "A humanoid robot framework with security vulnerabilities", ""},
		{"paper", "Robots", strings.Repeat("filler ", 300) + "remote code execution"},
		{"cve", "CVE-2026-25874", "LeRobot unsafe pickle deserialization"},
		{"paper", "Hacking agricultural autonomous tractors via GNSS spoofing", ""},
		{"paper", "Security flaws in surgical robots allow remote manipulation", ""},
		{"paper", "Exoskeleton firmware backdoor disable joint limits", ""},
		{"paper", "Underwater ROV MAVLink command injection", ""},
		{"cve", "CVE-2026-90001", "ROS MoveIt path traversal in robot arm planning"},
		{"cve", "CVE-2026-90002", "Unmanned surface vehicle (USV) remote control hijacking via spoofed telemetry"},
		{"cve", "CVE-2026-90003", "Robotic manipulator firmware backdoor"},
	}
	for _, c := range keep {
		it := EvidenceItem{Source: "arxiv", ItemType: c.kind, Title: c.title, Summary: c.summary}
		if !EvaluateAndEnrich(&it, false) {
			t.Errorf("dropped: %s", c.title)
		}
	}
	// Word collisions such as "Robot Framework command injection" or "MoveIt file transfer" pass
	// this domain gate; the learned filter in ai/relevance.py rejects them (test_relevance.py).
	drop := []string{
		"Humanoid locomotion is vulnerable to noise",
		"A new VLA benchmark for robot manipulation",
		"Prompt injection in a chatbot",
		"Deep learning for medical image diagnosis of tumors",
		"Drone photography composition tips",
		"Progress MOVEit Transfer authentication bypass vulnerability",
		"MOVEit Transfer SQL injection vulnerability",
		"OpenProject robots.txt vulnerability exposes project identifiers",
		"BigAnt Server 2.52 - 'USV' Remote Buffer Overflow vulnerability",
		"BigAnt Server 2.52 USV Buffer Overflow vulnerability",
		"Eaton Network Shutdown Module requires one USV module vulnerability",
		"WordPress Plugin Simple Image Manipulator 1.0 - Arbitrary File Download vulnerability",
		"WordPress 99 Robots WP Background Takeover Advertisements vulnerability",
		"Scrapy robots.txt sitemap server-side request forgery vulnerability",
		"RuggedCom Rugged Operating System (ROS) password generator vulnerability",
		"Harbor registry robot accounts anonymous access vulnerability",
	}
	for _, title := range drop {
		it := EvidenceItem{Source: "arxiv", ItemType: "paper", Title: title}
		if EvaluateAndEnrich(&it, false) {
			t.Errorf("kept: %s", title)
		}
	}
}

func TestStoreDedupeMigrationAndSafety(t *testing.T) {
	path := filepath.Join(t.TempDir(), "items.jsonl")
	old := `{"id":"arxiv:abc","source":"arxiv","item_type":"paper","url":"http://arxiv.org/abs/2601.00001v2","title":"A long enough paper title here","triage_status":"verified"}` + "\n"
	os.WriteFile(path, []byte(old), 0o644)
	s, err := NewStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if s.Upsert(EvidenceItem{ID: paperID("s2", "2601.00001", "", "x"), Source: "semanticscholar", ItemType: "paper"}) {
		t.Error("same arXiv paper added twice")
	}
	if s.items["arxiv:2601.00001"].TriageStatus != StatusVerified {
		t.Error("triage status lost in migration")
	}
	s.Upsert(EvidenceItem{ID: "nvd:CVE-2026-1", CVEID: "CVE-2026-1", Source: "nvd", ItemType: "cve", EvidenceScore: 40})
	s.MarkKnownExploited("CVE-2026-1")
	if got := s.items["nvd:CVE-2026-1"]; !got.KnownExploited || got.EvidenceScore != 55 {
		t.Errorf("KEV merge: %+v", got)
	}
	if err := s.Save(); err != nil {
		t.Fatal(err)
	}

	os.WriteFile(path, []byte("{broken\n"), 0o644)
	if _, err := NewStore(path); err == nil {
		t.Error("damaged database must not load")
	}
}

type fakeTransport func(*http.Request) (int, string)

func (f fakeTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	code, body := f(r)
	return &http.Response{StatusCode: code, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(body))}, nil
}

// Every collector against canned responses in the documented shape of each API.
func TestAllCollectors(t *testing.T) {
	now := time.Now().UTC()
	d, ts := now.Format("2006-01-02"), now.Format(time.RFC3339)
	ghsa := `[{"ghsa_id":"GHSA-aaaa","summary":"RCE in lerobot","description":"unauthenticated","published_at":"` + ts + `","updated_at":"` + ts + `"}]`
	text := "Jailbreak attacks on humanoid robot policies"
	f := NewFetcher()
	f.pace = func(*url.URL) time.Duration { return 0 }
	f.backoff = 0
	f.client.Transport = fakeTransport(func(r *http.Request) (int, string) {
		u := r.URL.String()
		has := func(s string) bool { return strings.Contains(u, s) }
		switch {
		case has("modules_metadata"):
			return 200, `{"a":{"name":"Universal Robots controller RCE","fullname":"exploit/x","references":["CVE-2026-20002"],"path":"/modules/x.rb"}}`
		case has("cves.json"):
			return 200, `{"ID":"CVE-2026-20002","Info":{"Name":"Unitree robot RCE"},"file_path":"http/x.yaml"}`
		case has("PoC-in-GitHub/master/2026/CVE-2026-20002.json"):
			return 200, `[{"html_url":"https://github.com/a/poc"}]`
		case has("PoC-in-GitHub"):
			return 404, ""
		case has("first.org"):
			return 200, `{"data":[{"cve":"CVE-2026-20002","epss":"0.42"}]}`
		case has("euvdservices"):
			return 200, `{"items":[{"id":"EUVD-1","description":"KUKA robot overflow","datePublished":"` + now.Format("Jan 2, 2006, 3:04:05 PM") + `","baseScore":8,"aliases":"CVE-2026-20009\n"}]}`
		case has("/search/issues"):
			return 200, `{"items":[{"title":"Robot security vulnerability","html_url":"https://github.com/a/b/issues/1","created_at":"` + ts + `"}]}`
		case has("dblp.org"):
			return 200, `{"result":{"hits":{"hit":[{"info":{"title":"Attacks on robots","year":"` + now.Format("2006") + `","url":"https://dblp.org/x"}}]}}}`
		case has("europepmc"):
			return 200, `{"resultList":{"result":[{"id":"1","source":"MED","title":"Surgical robot cybersecurity","firstPublicationDate":"` + d + `"}]}}`
		case has("zenodo"):
			return 200, `{"hits":{"hits":[{"links":{"self_html":"https://zenodo.org/records/1"},"metadata":{"title":"Robot cybersecurity data","publication_date":"` + d + `"}}]}}`
		case has("doaj"):
			return 200, `{"results":[{"id":"1","bibjson":{"title":"Drone spoofing attacks","year":"` + now.Format("2006") + `"}}]}`
		case has("nvd.nist.gov"):
			return 200, `{"totalResults":1,"vulnerabilities":[{"cve":{"id":"CVE-2026-20002","published":"` + ts + `","descriptions":[{"lang":"en","value":"Unitree robot command injection"}],"metrics":{"cvssMetricV31":[{"cvssData":{"baseScore":9.8}}]}}}]}`
		case has("kev-data"):
			return 200, `{"vulnerabilities":[{"cveID":"CVE-2026-20002","product":"robot","dateAdded":"` + d + `"}]}`
		case has("changes.csv"):
			return 200, `"2026/a.json","` + ts + `"`
		case has("2026/a.json"):
			return 200, `{"document":{"title":"KUKA robot controller","tracking":{"id":"ICSA-1","initial_release_date":"` + ts + `"}},"vulnerabilities":[{"cve":"CVE-2026-20003"}]}`
		case has("/search/repositories"):
			return 200, `{"items":[{"full_name":"a/unitree-exploit","created_at":"` + ts + `"},{"full_name":"a/vla-attack","description":"` + text + `","created_at":"` + ts + `"}]}`
		case has("aliasrobotics/RVD"):
			return 200, `[{"number":1,"title":"VGo Robot vulnerability: OS Command Injection","body":"{\"type\": \"vulnerability\"}","created_at":"` + ts + `"}]`
		case has("api.github.com"):
			return 200, ghsa
		case has("osv.dev"):
			return 200, `{"vulns":[{"id":"PYSEC-1","details":"pickle","modified":"` + ts + `"}]}`
		case has("exploitdb"):
			return 200, "id,description,date_published,codes\n1,Robot controller RCE," + d + ",CVE-2026-20004\n"
		case has("arxiv.org"):
			return 200, `<feed xmlns="http://www.w3.org/2005/Atom"><entry><id>http://arxiv.org/abs/2612.00001v1</id><title>` + text + `</title><published>` + ts + `</published></entry></feed>`
		case has("openalex"):
			return 200, `{"meta":{"next_cursor":null},"results":[{"id":"W1","title":"Embodied agents","publication_date":"` + d + `","abstract_inverted_index":{"backdoor":[0],"attacks":[1]}}]}`
		case has("semanticscholar"):
			return 200, `{"data":[{"paperId":"p","title":"` + text + `","publicationDate":"` + d + `","externalIds":{"ArXiv":"2612.00001","CorpusId":5}}]}`
		case has("crossref"):
			return 200, `{"message":{"items":[{"DOI":"10.1/x","title":["Drone spoofing attacks"],"issued":{"date-parts":[[2026,12,1]]}}]}}`
		case has("huggingface"):
			return 200, `[{"paper":{"id":"2612.00002","title":"VLA data poisoning","publishedAt":"` + ts + `"}}]`
		case has("hn.algolia"):
			return 200, `{"hits":[{"objectID":"1","title":"Robot vacuum hacked","created_at":"` + ts + `"}]}`
		default:
			return 200, `<rss version="2.0"><channel><item><title>Humanoid robot vulnerability</title><link>https://example.com/a</link><pubDate>` + now.Format(time.RFC1123Z) + `</pubDate></item></channel></rss>`
		}
	})
	cfg, err := loadConfig("")
	if err != nil {
		t.Fatal(err)
	}
	env := &Env{F: f, Cfg: cfg, Start: now.AddDate(0, 0, -30), End: now, Enrich: true}
	for _, src := range allSources {
		items, err := src.Collect(context.Background(), env)
		if err != nil {
			t.Errorf("%s: %v", src.Name, err)
		}
		kept := 0
		for _, c := range items {
			it := c.Item
			if EvaluateAndEnrich(&it, c.Trusted) {
				kept++
			}
		}
		if kept == 0 {
			t.Errorf("%s: nothing kept (%d fetched)", src.Name, len(items))
		}
	}
	store, _ := NewStore(filepath.Join(t.TempDir(), "items.jsonl"))
	if err := runCollection(context.Background(), store, env, allSources); err != nil {
		t.Fatal(err)
	}
	if !store.items["nvd:CVE-2026-20002"].KnownExploited {
		t.Error("NVD record not marked as known exploited")
	}
	if it := store.items["nvd:CVE-2026-20002"]; it.EPSS != 0.42 || !slices.Contains(it.Exploits, "https://github.com/a/poc") || len(it.Exploits) < 3 {
		t.Errorf("enrichment: %+v", it)
	}
}

func TestRVDOnlyKeepsReportedVulnerabilities(t *testing.T) {
	for _, c := range []struct {
		title, body string
		keep        bool
	}{
		{"VGo Robot vulnerability: OS Command Injection", `{"type": "vulnerability"}`, true},
		{"Old issue without type", "CVE-2020-10278", true},
		{"ROS 2 Trajectory topic vulnerable to DoS", "```yaml { \"type\": \"vulnerability\" }", true},
		{"Hardcoded default credentials on IRC 5 OPC Server", `{"type": "exposure"}`, true},
		{"DDS Security Access Control bypass", `{"type": "weakness"}`, true},
		{"RVD#1044: (warning) fscanf()", `{"type": "bug"}`, false},
		{"memory leak in rcl", `{"type": "weakness"}`, false},
		{"Demo", "", false},
		{"test", "", false},
		{"readme update", "", false},
	} {
		if got := rvdVulnerability(c.title, c.body); got != c.keep {
			t.Errorf("%q: got %v, want %v", c.title, got, c.keep)
		}
	}
}

func TestRetryAndStatus(t *testing.T) {
	f := NewFetcher()
	f.backoff = 0
	f.pace = func(*url.URL) time.Duration { return 0 }
	calls := 0
	f.client.Transport = fakeTransport(func(*http.Request) (int, string) {
		calls++
		if calls < 3 {
			return 503, ""
		}
		return 200, "ok"
	})
	if body, _, err := f.Do(context.Background(), "GET", "https://x.test/", nil, nil); err != nil || string(body) != "ok" {
		t.Fatal(string(body), err)
	}
}

func TestLegacyCategoriesMigrate(t *testing.T) {
	got := legacyCategories([]byte(`{"id":"a","old_categories":["R01"]}`))
	if len(got) != 1 || got[0] != "R01" {
		t.Fatal(got)
	}
}

func TestEnvFile(t *testing.T) {
	t.Setenv("T_NEW", "")
	t.Setenv("T_SET", "shell")
	path := filepath.Join(t.TempDir(), ".env")
	os.WriteFile(path, []byte("\ufeff# c\r\nT_NEW=\"a=b\"\r\nT_SET=file\r\n"), 0o600)
	if err := loadEnvFile(path); err != nil {
		t.Fatal(err)
	}
	if os.Getenv("T_NEW") != "a=b" || os.Getenv("T_SET") != "shell" {
		t.Error(os.Getenv("T_NEW"), os.Getenv("T_SET"))
	}
}

func TestProgress(t *testing.T) {
	var out strings.Builder
	p := NewProgress(&out, 2)
	ctx, task := p.Start(context.Background(), "nvd")
	setSteps(ctx, 4)
	step(ctx)
	p.Report()
	task.Finish(3, nil)
	if s := out.String(); !strings.Contains(s, "nvd 1/4 (25%)") || !strings.Contains(s, "(1/2) done") {
		t.Fatal(s)
	}
}

// Titles the previous generation of the collector was meant to find.
func TestRecallFromPreviousVersion(t *testing.T) {
	for _, title := range []string{
		"Gemini Robotics security vulnerability",
		"AgiBot remote code execution",
		"UBTech backdoor",
		"Figure AI robot hacked",
		"Apptronik cyberattack",
		"Tesla Optimus hijacked",
		"Booster Robotics vulnerability",
		"Robotaxis spoofing attack",
		"MuJoCo deserialization vulnerability",
		"robosuite command injection",
		"pymavlink buffer overflow",
		"MAVSDK denial of service",
		"roslibpy unauthenticated",
		"NVIDIA Isaac vulnerability",
		"Model poisoning in embodied agents",
		"Adversarial inputs for robot policies",
		"LLM-powered drones jailbreak",
	} {
		it := EvidenceItem{Source: "googlenews", ItemType: "news", Title: title}
		if !EvaluateAndEnrich(&it, false) {
			t.Errorf("dropped: %s", title)
		}
	}
}
