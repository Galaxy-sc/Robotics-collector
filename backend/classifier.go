package main

import (
	"html"
	"math"
	"regexp"
	"sort"
	"strings"
)

var (
	htmlTagRe    = regexp.MustCompile(`<[^>]*>`)
	whitespaceRe = regexp.MustCompile(`\s+`)

	// Genuine cyber-physical robotics platforms, middleware, and OEMs.
	// This is the positive domain gate; deciding what is noise happens in ai/relevance.py,
	// where a learned model uses examples and human feedback instead of a word list.
	physicalRobotRe = regexp.MustCompile(`(?i)\b(` + strings.Join([]string{
		`ros`, `ros\s?2`, `sros2?`, `dds`, `cyclonedds`, `fast-?rtps`, `fast-?dds`,
		`mavlink`, `ardupilot`, `px4`, `moveit2?`, `nav2`, `rclcpp`, `rclpy`, `rosbridge`, `micro-?ros`, `can-fd`,
		`robots?`, `robotics?`, `cobots?`, `humanoids?`, `quadrupeds?`, `exoskeletons?`,
		`amrs?`, `agvs?`, `uavs?`, `ugvs?`, `drones?`, `quadcopters?`,
		`teleoperat\w*`, `unitree`, `universal robots`, `polyscope`, `mirobot`,
		`mobile industrial robots`, `kuka`, `fanuc`, `yaskawa`, `robotstudio`, `robotware`,
		`ecovacs`, `deebot`, `roomba`, `roborock`, `yarbo`, `ghost robotics`, `packbot`, `reachy`,
		`lerobot`, `dynamixel`, `boston dynamics`, `agility robotics`,
		`agi-?bot`, `ubtech`, `figure ai`, `apptronik`, `tesla optimus`, `booster robotics`, `gemini robotics`,
		`robotaxis?`, `mujoco`, `robosuite`, `pymavlink`, `mavsdk`, `roslibpy`, `nvidia isaac`,
	}, "|") + `)\b`)

	// Physical AI: embodied agents, VLA policies, robot learning stacks, autonomous driving.
	physicalAIRe = regexp.MustCompile(`(?i)\b(` + strings.Join([]string{
		`physical ai`, `physical intelligence`, `embodied(?:[\s-]+(?:ai|agents?|intelligence|llms?|systems?))?`,
		`vision[\s-]+language[\s-]+action`, `vlas?`, `openvla`, `gr00t`, `lerobot`,
		`robot(?:ic)?\s+(?:learning|polic(?:y|ies)|foundation models?|manipulation)`,
		`visuomotor`, `diffusion polic(?:y|ies)`, `manipulation polic(?:y|ies)`, `sim[\s-]?(?:to|2)[\s-]?real`,
		`vision[\s-]+and[\s-]+language navigation`, `isaac[\s-]+(?:sim|lab|gym|ros)`,
		`(?:llm|vlm|language model)[\s-](?:controlled|driven|powered|enabled|based)\s+(?:robots?|robotics?|agents? in the physical world)`,
		`autonomous (?:driving|vehicles?)`, `self[\s-]driving`,
	}, "|") + `)\b`)

	// Strict security indicators (avoids ambiguous academic verbs like "exploits"; see benignVulnRe).
	strictSecurityRe = regexp.MustCompile(`(?i)\b(` + strings.Join([]string{
		`cve-\d{4}-\d{4,}`, `cwe-\d+`, `command injection`, `code injection`, `remote code execution`,
		`rce`, `buffer overflows?`, `use-after-free`, `deserializ\w*`,
		`authentication bypass`, `unauthenticated`, `denial[\s-]of[\s-]service`,
		`hard-?coded\s+(?:credentials?|passwords?|keys?)`, `default\s+(?:passwords?|credentials?)`,
		`privilege escalation`, `path traversal`, `backdoor(?:s|ed|ing)?`, `trojan\w*`, `ransomware`, `malware`,
		`cyber[\s-]?security`, `cyber[\s-]?attacks?`, `security\s+(?:risks?|threats?|flaws?|analysis|audit|bugs?|holes?)`,
		`vulnerabilit(?:y|ies)`, `attack surfaces?`, `red[\s-]?team\w*`,
		`adversarial\s+(?:attacks?|patch(?:es)?|perturbations?|examples?|inputs?|instructions?|prompts?|textures?|objects?)`,
		`(?:physical|black[\s-]box|stealthy|universal|injection|poisoning|spoofing|hijacking|transferable)\s+attacks?`,
		`attacks?\s+(?:on|against)`, `(?:data|model)[\s-]poisoning`, `poisoned`, `hijack(?:s|ed|ing)?`,
		`prompt[\s-]injections?`, `jailbr(?:eak\w*|oken)`, `(?:sensor|gps|gnss|lidar|camera|radar|imu)\s+(?:spoof\w*|jamming)`,
		`spoofing`, `man-in-the-middle`, `mitm`, `unencrypted`, `cleartext`, `firmware\s+tamper\w*`,
		`hack(?:s|ed|ers?|ing)`, `zero[\s-]day`,
	}, "|") + `)\b`)

	// Robustness phrasing that is not a security finding ("vulnerable to noise").
	benignVulnRe = regexp.MustCompile(`(?i)\bvulnerab(?:le|ility|ilities)\s+to\s+(?:noise|occlusions?|distribution shifts?|lighting|falls?|falling|disturbances?|drift)\b`)

	kineticSignalRe = regexp.MustCompile(`(?i)\b(actuators?|trajector(?:y|ies)|motion|takeover|hijack\w*|physical (?:harm|damage)|unsafe (?:actions?|behaviou?rs?)|e-?stop|safety plc|collisions?)\b`)
)

// RiskTaxonomy names the robotics risk categories.
var RiskTaxonomy = map[string]string{
	"R01": "Exposed Middleware & Computational Graph (ROS/DDS)",
	"R02": "Broken Authentication & Hardcoded Credentials",
	"R03": "Safety Controller & Kinetic Limit Bypass",
	"R04": "Insecure Fleet, Cloud & Companion App Ecosystem",
	"R05": "Unverified Firmware, OTA & Program Integrity",
	"R06": "Embodied AI, LLM & VLA Policy Manipulation",
	"R07": "Sensor, Perception & Localization Spoofing",
	"R08": "Insecure Wireless & Tactical Control Links",
	"R09": "Robotics SDK, Simulation & Supply-Chain Risks",
	"R10": "Mobile Sensor Privacy & Unauthorized Surveillance",
}

var categoryMatchers = map[string]*regexp.Regexp{
	"R01": regexp.MustCompile(`(?i)\b(ros|ros\s?2|sros2|dds|cyclonedds|fast-?rtps|fast-?dds|computational graph|roslaunch|rostopic|rosbridge|nav2)\b`),
	"R02": regexp.MustCompile(`(?i)\b(unauthenticated|hard-?coded|default passwords?|default credentials?|authentication bypass|missing authentication)\b`),
	"R03": regexp.MustCompile(`(?i)\b(e-?stop|safety plc|torque|speed limit|force limit|safety filters?|safety constraints?|safety guardrails?|collisions?|physical harm|unsafe actions?)\b`),
	"R04": regexp.MustCompile(`(?i)\b(fleet|mqtt|cloud|apk|mobile app|companion app|websocket|cross-tenant|remote inference|policy server)\b`),
	"R05": regexp.MustCompile(`(?i)\b(firmware|ota|unsigned|secure boot|urcaps)\b`),
	"R06": regexp.MustCompile(`(?i)\b(vlas?|vision[\s-]+language[\s-]+action|embodied|physical ai|robot polic(?:y|ies)|prompt[\s-]injections?|jailbr(?:eak\w*|oken)|adversarial (?:patch(?:es)?|instructions?|prompts?)|data poisoning|(?:llm|vlm)[\s-](?:controlled|driven|powered|based))\b`),
	"R07": regexp.MustCompile(`(?i)\b(lidar|radar|imu|gnss|gps|slam|tactile|spoof\w*|phantom|perception attacks?|visual attacks?|adversarial (?:patch(?:es)?|textures?|objects?))\b`),
	"R08": regexp.MustCompile(`(?i)\b(ble|bluetooth|mavlink|cleartext|unencrypted|wpa2|rf\s+(?:range|link)|teleoperat\w*)\b`),
	"R09": regexp.MustCompile(`(?i)\b(sdk|pickle|deserializ\w*|supply[\s-]chain|hugging\s?face|package|model weights?|checkpoints?)\b`),
	"R10": regexp.MustCompile(`(?i)\b(camera\s+feeds?|microphones?|surveillance|video\s+streams?|privacy|telemetry|gdpr)\b`),
}

var segmentMatchers = map[string]*regexp.Regexp{
	"industrial":         regexp.MustCompile(`(?i)\b(industrial|cobots?|fanuc|kuka|abb|yaskawa|universal robots|plc)\b`),
	"humanoid":           regexp.MustCompile(`(?i)\b(humanoids?|quadrupeds?|unitree|boston dynamics|ghost robotics|agility robotics|optimus)\b`),
	"amr-ugv":            regexp.MustCompile(`(?i)\b(amrs?|agvs?|ugvs?|mobile industrial|mir100|packbot|warehouse robots?)\b`),
	"uav-drone":          regexp.MustCompile(`(?i)\b(drones?|uavs?|quadcopters?|dji|autel|mavlink|ardupilot|px4)\b`),
	"consumer":           regexp.MustCompile(`(?i)\b(vacuum|roomba|roborock|ecovacs|deebot|lawn\s?mower|yarbo|eilik\w*|toy)\b`),
	"medical":            regexp.MustCompile(`(?i)\b(surgical|medical robots?|hospital robots?|raven ii|da vinci|exoskeletons?)\b`),
	"middleware":         regexp.MustCompile(`(?i)\b(ros|ros2|sros2|dds|cyclonedds|fastrtps|fast-dds|nav2|lerobot)\b`),
	"autonomous-vehicle": regexp.MustCompile(`(?i)\b(autonomous (?:driving|vehicles?)|self[\s-]driving)\b`),
}

var sourceAuthority = map[string]int{
	"kev": 35, "seed": 32, "nvd": 30, "ghsa": 29, "osv": 29, "rvd": 28, "cisa": 28,
	"exploit-db": 26, "metasploit": 28, "nuclei": 26, "euvd": 29, "github-exploit": 14, "github-issue": 10,
	"dblp": 14, "europepmc": 16, "zenodo": 12, "doaj": 16, "zdi": 25, "mir": 24, "gh-poc": 22,
	"arxiv": 18, "openalex": 18, "semanticscholar": 18, "crossref": 16, "huggingface": 16,
	"github": 12, "gh-repo": 12, "robotreport": 10, "rss": 10, "googlenews": 8, "hackernews": 8,
}

// StripHTML removes raw HTML tags and normalizes whitespace in RSS descriptions.
func StripHTML(raw string) string {
	unescaped := html.UnescapeString(raw)
	noTags := htmlTagRe.ReplaceAllString(unescaped, " ")
	return strings.TrimSpace(whitespaceRe.ReplaceAllString(noTags, " "))
}

const maxSummaryRunes = 1500

// EvaluateAndEnrich validates domain relevance and populates risk categories.
// trusted marks records that come from a known robotics package or repository.
// Returns false if the item is classified as non-robotics noise.
func EvaluateAndEnrich(item *EvidenceItem, trusted bool) bool {
	item.Title = StripHTML(item.Title)
	// Classify on the complete text; truncate only what is stored.
	item.Summary = StripHTML(item.Summary)
	fullText := item.Title + " " + item.Summary
	isAI := physicalAIRe.MatchString(fullText)

	if item.Source != "seed" && !trusted {
		if !isAI && !physicalRobotRe.MatchString(fullText) {
			return false
		}
		switch item.ItemType {
		case "paper", "news", "repo":
			if !strictSecurityRe.MatchString(benignVulnRe.ReplaceAllString(fullText, "")) {
				return false
			}
		}
	}
	item.PhysicalAI = isAI
	if r := []rune(item.Summary); len(r) > maxSummaryRunes {
		item.Summary = string(r[:maxSummaryRunes]) + "..."
	}

	var cats []string
	for code, rx := range categoryMatchers {
		if rx.MatchString(fullText) {
			cats = append(cats, code)
		}
	}
	sort.Strings(cats)
	if len(cats) == 0 {
		cats = []string{"UNMAPPED"}
	}
	item.Categories = cats

	var segs []string
	for seg, rx := range segmentMatchers {
		if rx.MatchString(fullText) {
			segs = append(segs, seg)
		}
	}
	sort.Strings(segs)
	if len(segs) == 0 {
		segs = []string{"general"}
	}
	item.Segments = segs

	if isAI {
		item.Segments = append(item.Segments, "physical-ai")
	}

	if item.CWEs == nil {
		item.CWEs = []string{}
	}

	item.KineticImpact = kineticSignalRe.MatchString(fullText)

	score := sourceAuthority[item.Source]
	if score == 0 {
		score = 10
	}
	if item.CVSSScore > 0 {
		score += int(math.Min(25, item.CVSSScore*2.5))
	} else if item.ItemType == "cve" || item.ItemType == "advisory" || item.ItemType == "vuln" {
		score += 12
	}
	if item.KineticImpact {
		score += 15
	}
	if item.HasPoC || item.Source == "kev" || item.Source == "exploit-db" {
		score += 15
	}
	if cats[0] != "UNMAPPED" {
		score += int(math.Min(10, float64(len(cats)*4)))
	}
	if item.KnownExploited && item.Source != "kev" {
		score += 15
	}
	if score > 100 {
		score = 100
	}
	item.EvidenceScore = score
	item.Relevance = relevanceFor(score)
	return true
}
func relevanceFor(score int) string {
	switch {
	case score >= 60:
		return "high"
	case score >= 40:
		return "medium"
	default:
		return "low"
	}
}
