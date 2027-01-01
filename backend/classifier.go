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
		`ros`, `ros\s?2`, `sros2?`, `dds`, `dds security`, `opendds`, `zenoh`, `cyclonedds`, `fast-?rtps`, `fast-?dds`,
		`mavlink`, `ardupilot`, `px4`, `(?-i:MoveIt)2?`, `moveit2`, `nav2`, `rclcpp`, `rclpy`, `rosbridge`, `micro-?ros`, `can-fd`,
		`gazebo`, `gz-sim`, `openpilot`,
		`robots?`, `robotics?`, `cobots?`, `humanoids?`, `quadrupeds?`, `exoskeletons?`, `exosuits?`,
		`amrs?`, `agvs?`, `uavs?`, `ugvs?`, `drones?`, `quadcopters?`, `robotaxis?`,
		`teleoperat\w*`, `unitree`, `universal robots`, `polyscope`, `mirobot`,
		`mobile industrial robots`, `kuka`, `fanuc`, `yaskawa`, `robotstudio`, `robotware`,
		`abb robot\w*`, `kawasaki robotics`, `st(?:ä|a)ubli`, `comau`, `denso robot\w*`, `epson robot\w*`,
		`yamaha robot\w*`, `dobot`, `robotiq`, `clearpath`, `pal robotics`, `kinova`, `fetch robotics`, `omron ld`,
		`locus robotics`, `geek\+`, `autostore`, `serve robotics`, `kiwibot`, `starship technologies`, `nuro`,
		`waymo`, `zoox`, `wayve`, `mobileye`, `comma ai`, `autoware`, `apollo autonomous`, `openvla`, `openpi`,
		`1x technologies`, `neura robotics`, `kepler robot`, `pudu`, `keenon`, `bear robotics`, `diligent robotics`,
		`intuitive surgical`, `da vinci surgical`, `medtronic hugo`, `stryker mako`, `ekso`, `rewalk`, `wandercraft`, `sarcos`,
		`blue robotics`, `bluerov`, `saab seaeye`, `oceaneering`, `carbon robotics`, `naio technologies`, `farmwise`,
		`built robotics`, `dusty robotics`, `jaibot`, `skydio`, `autel robotics`, `zipline`, `anduril`, `shield ai`,
		`mammotion`, `eufy`, `sharkninja`, `segway robot`, `ninebot`, `many\s?robotics`,
		`ecovacs`, `deebot`, `roomba`, `roborock`, `dreame`, `neato`, `yarbo`, `ghost robotics`, `packbot`, `reachy`,
		`lerobot`, `dynamixel`, `robotis`, `boston dynamics`, `agility robotics`,
		`agi-?bot`, `ubtech`, `figure ai`, `apptronik`, `tesla optimus`, `booster robotics`, `gemini robotics`,
		`surgical robots?`, `robot-assisted surgery`, `robotic surgery`, `medical robots?`, `rehabilitation robots?`,
		`agricultural robots?`, `agri-?robots?`, `harvesting robots?`, `weeding robots?`, `farm robots?`, `robot tractors?`,
		`(?:agricultural|autonomous|farm) tractors?`, `(?:robotic|autonomous) harvesters?`,
		`warehouse robots?`, `logistics robots?`, `delivery robots?`, `service robots?`, `cleaning robots?`,
		`inspection robots?`, `security robots?`, `patrol robots?`, `construction robots?`, `demolition robots?`,
		`underwater robots?`, `marine robots?`, `\brovs?\b`, `\bauvs?\b`, `\busvs?\b`,
		`swarm robotics`, `robot swarms?`, `legged robots?`, `bipedal`, `soft robots?`, `robot arms?`, `robotic arms?`,
		`(?:robotic|arm|dexterous)\s+manipulators?`, `end-?effectors?`, `grippers?`, `teach pendants?`,
		`mujoco`, `robosuite`, `pymavlink`, `mavsdk`, `roslibpy`, `nvidia isaac`, `qgroundcontrol`, `mission planner`,
	}, "|") + `)\b`)

	// Physical AI: embodied agents, VLA policies, robot learning stacks, autonomous driving.
	physicalAIRe = regexp.MustCompile(`(?i)\b(` + strings.Join([]string{
		`physical ai`, `physical intelligence`, `embodied(?:[\s-]+(?:ai|agents?|intelligence|llms?|systems?))?`,
		`vision[\s-]+language[\s-]+action`, `vlas?`, `openvla`, `gr00t`, `lerobot`,
		`robot(?:ic)?\s+(?:learning|polic(?:y|ies)|foundation models?|manipulation)`,
		`visuomotor`, `diffusion polic(?:y|ies)`, `manipulation polic(?:y|ies)`, `sim[\s-]?(?:to|2)[\s-]?real`,
		`vision[\s-]+and[\s-]+language navigation`, `isaac[\s-]+(?:sim|lab|gym|ros)`,
		`(?:llm|vlm|language model)[\s-](?:controlled|driven|powered|enabled|based)\s+(?:robots?|robotics?|agents? in the physical world)`,
		`autonomous (?:driving|vehicles?)`, `self[\s-]driving`, `robotaxi\w*`,
		`openpi`, `pi-?zero`, `gemini robotics`, `figure helix`, `dexterous manipulation`,
		`imitation learning`, `behavior cloning`, `locomotion polic(?:y|ies)`, `humanoid polic(?:y|ies)`,
		`robot(?:ic)? (?:manipulation|locomotion|grasping|teleoperation)`, `teleoperation`,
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
		`unauthorized access`, `improper authentication`, `missing authentication`, `access control`,
		`unprotected`, `weak (?:password|passwords|credential|credentials|authentication)`, `brute[\s-]force`,
		`replay attacks?`, `message injection`, `sensor injection`, `malicious (?:code|firmware|model|policy)`,
		`supply[\s-]chain attack`, `model extraction`, `membership inference`, `evasion attack`,
	}, "|") + `)\b`)

	// Phrases that contain a robotics word but are not about robots: file names,
	// file-transfer products, registry accounts, UPS modules, plugin names.
	// They are removed from the domain gate text only.
	nonRobotPhraseRe = regexp.MustCompile(`(?i)robots?[._\s-]?txt|robot[\s-]accounts?|image manipulators?|99 robots|'usv'|\busv\s+(?:modules?|buffers?|overflow|remote)|operating system \(ros\)|ruggedcom|moveit\s+(?:transfer|sftp|sql)|robot \(controller\)`)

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
	"R01": regexp.MustCompile(`(?i)\b(ros|ros\s?2|sros2|dds|dds security|opendds|zenoh|cyclonedds|fast-?rtps|fast-?dds|computational graph|roslaunch|rostopic|rosbridge|nav2|moveit2?|rclcpp|rclpy|micro-?ros|mavlink|gazebo|gz-sim|dora)\b`),
	"R02": regexp.MustCompile(`(?i)\b(unauthenticated|hard-?coded|default passwords?|default credentials?|authentication bypass|missing authentication|improper authentication|weak (?:password|credential)s?|brute[\s-]force|unprotected|no authentication|access control)\b`),
	"R03": regexp.MustCompile(`(?i)\b(e-?stop|emergency stop|safety plc|torque|speed limit|force limit|safety filters?|safety constraints?|safety guardrails?|collisions?|physical harm|unsafe actions?|actuators?|joint limits?|trajector(?:y|ies)|motion limits?)\b`),
	"R04": regexp.MustCompile(`(?i)\b(fleet|mqtt|cloud|apk|mobile app|companion app|websocket|cross-tenant|remote inference|policy server|fleet management|ota server|telemetry|remote (?:control|operation|monitoring)|companion)\b`),
	"R05": regexp.MustCompile(`(?i)\b(firmware|ota|unsigned|secure boot|urcaps|bootloader|signed firmware|update server|update mechanism|rollback)\b`),
	"R06": regexp.MustCompile(`(?i)\b(vlas?|vision[\s-]+language[\s-]+action|embodied|physical ai|robot polic(?:y|ies)|prompt[\s-]injections?|jailbr(?:eak\w*|oken)|adversarial (?:patch(?:es)?|instructions?|prompts?)|data poisoning|(?:llm|vlm)[\s-](?:controlled|driven|powered|based)|openvla|openpi|gr00t|humanoid polic(?:y|ies)|imitation learning|behavior cloning|world model|embodied agent)\b`),
	"R07": regexp.MustCompile(`(?i)\b(lidar|radar|imu|gnss|gps|slam|tactile|spoof\w*|phantom|perception attacks?|visual attacks?|adversarial (?:patch(?:es)?|textures?|objects?)|ultrasonic|infrared|depth camera|stereo camera|visual odometry|localization|mapping|jamming)\b`),
	"R08": regexp.MustCompile(`(?i)\b(ble|bluetooth|mavlink|cleartext|unencrypted|wpa2|wifi|wi-?fi|rf\s+(?:range|link)|teleoperat\w*|rfid|nfc|zigbee|lora|radio|remote controller|rc link|replay attacks?)\b`),
	"R09": regexp.MustCompile(`(?i)\b(sdk|pickle|deserializ\w*|supply[\s-]chain|hugging\s?face|package|model weights?|checkpoints?|pypi|npm|ros package|apt|docker|container|compiler|toolchain|model (?:card|registry))\b`),
	"R10": regexp.MustCompile(`(?i)\b(camera\s+feeds?|microphones?|surveillance|video\s+streams?|privacy|telemetry|gdpr|recording|sensor data|location data)\b`),
}

var segmentMatchers = map[string]*regexp.Regexp{
	"industrial":         regexp.MustCompile(`(?i)\b(industrial|cobots?|fanuc|kuka|abb|yaskawa|universal robots|plc)\b`),
	"humanoid":           regexp.MustCompile(`(?i)\b(humanoids?|quadrupeds?|unitree|boston dynamics|ghost robotics|agility robotics|optimus)\b`),
	"amr-ugv":            regexp.MustCompile(`(?i)\b(amrs?|agvs?|ugvs?|mobile industrial|mir100|packbot|warehouse robots?)\b`),
	"uav-drone":          regexp.MustCompile(`(?i)\b(drones?|uavs?|quadcopters?|dji|autel|mavlink|ardupilot|px4)\b`),
	"consumer":           regexp.MustCompile(`(?i)\b(vacuum|roomba|roborock|ecovacs|deebot|lawn\s?mower|yarbo|eilik\w*|toy)\b`),
	"medical":            regexp.MustCompile(`(?i)\b(surgical|medical robots?|hospital robots?|rehabilitation robots?|raven ii|da vinci|exoskeletons?|exosuits?|stryker mako|medtronic hugo)\b`),
	"middleware":         regexp.MustCompile(`(?i)\b(ros|ros2|sros2|dds|cyclonedds|fastrtps|fast-dds|zenoh|nav2|moveit|lerobot|gazebo|dora|rclcpp|rclpy|micro-ros)\b`),
	"autonomous-vehicle": regexp.MustCompile(`(?i)\b(autonomous (?:driving|vehicles?)|self[\s-]driving|robotaxis?|waymo|cruise|zoox|nuro|mobileye|openpilot|autoware|apollo)\b`),
	"agriculture":        regexp.MustCompile(`(?i)\b(agricultural robots?|agri-?robots?|harvesting robots?|weeding robots?|farm robots?|robot tractors?|carbon robotics|naio|farmwise|mammotion|navimow|husqvarna|automower|yarbo)\b`),
	"construction":       regexp.MustCompile(`(?i)\b(construction robots?|demolition robots?|built robotics|dusty robotics|jaibot|hilti robot)\b`),
	"logistics":          regexp.MustCompile(`(?i)\b(warehouse robots?|logistics robots?|delivery robots?|amrs?|agvs?|locus robotics|geek\+|autostore|serve robotics|kiwibot|starship technologies|nuro)\b`),
	"underwater":         regexp.MustCompile(`(?i)\b(underwater robots?|marine robots?|\brovs?\b|\bauvs?\b|\busvs?\b|bluerov|blue robotics|seaeye|oceaneering)\b`),
	"inspection":         regexp.MustCompile(`(?i)\b(inspection robots?|security robots?|patrol robots?|cleaning robots?|service robots?|pudu|keenon|bear robotics|diligent robotics)\b`),
	"defense":            regexp.MustCompile(`(?i)\b(defense robots?|military robots?|unmanned (?:ground|aerial|surface) (?:vehicles?|systems?)|anduril|shield ai|packbot|ugvs?)\b`),
	"swarm":              regexp.MustCompile(`(?i)\b(swarm robotics|robot swarms?|multi-robot|robot fleet|fleet of robots)\b`),
	"teleoperation":      regexp.MustCompile(`(?i)\b(teleoperat\w*|remote operation|remote control|teach pendant)\b`),
	"simulation":         regexp.MustCompile(`(?i)\b(simulation|sim-to-real|gazebo|isaac sim|isaac lab|mujoco|robosuite|digital twin)\b`),
	"exoskeleton":        regexp.MustCompile(`(?i)\b(exoskeletons?|exosuits?|rehabilitation robots?|ekso|rewalk|wandercraft|sarcos)\b`),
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
		if !isAI && !physicalRobotRe.MatchString(nonRobotPhraseRe.ReplaceAllString(fullText, " ")) {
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
