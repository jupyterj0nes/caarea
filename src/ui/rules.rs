//! Rules of the analyst's own, fired from the window over the rows that are open. A rule is
//! a handful of conditions that must all hold on a row, each a field of the row and a list
//! of texts any of which will do; it says what it looks for in a sentence, so reading a rule
//! teaches what it hunts. They are apart from the rules of the engine (`crate::hunt`), which
//! judge the evidence while it is read and write their word into the timeline: these judge
//! nothing, they show what would fire, at once, and are there to be changed and fired again.

use std::path::{Path, PathBuf};

use rayon::prelude::*;
use serde_json::{json, Value};

use super::data::{holds, Row, Timeline};

/// How much a hit of the rule should weigh on the reader.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    Low,
    Medium,
    High,
}

impl Level {
    pub const ALL: [Level; 3] = [Level::Low, Level::Medium, Level::High];

    pub fn word(self) -> &'static str {
        match self {
            Level::Low => "low",
            Level::Medium => "medium",
            Level::High => "high",
        }
    }

    pub fn of(word: &str) -> Level {
        match word.trim().to_ascii_lowercase().as_str() {
            "high" => Level::High,
            "medium" => Level::Medium,
            _ => Level::Low,
        }
    }
}

/// What of a row a condition looks at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Field {
    /// The file name of the process.
    Process,
    /// The process with its folders.
    Path,
    /// The file name of the process that started it.
    Creator,
    /// Any process above it in the tree of its host: its creator, the creator of that one...
    Ancestor,
    Command,
    User,
    Artifact,
    Host,
    /// The process and its creator, held against a table of who starts what: the text of
    /// the condition is the table, a line a fact (see `Table`).
    Family,
}

impl Field {
    pub const ALL: [Field; 9] = [Field::Process, Field::Path, Field::Creator, Field::Ancestor, Field::Command, Field::User, Field::Artifact, Field::Host, Field::Family];

    /// The name it is kept by in the file, and shown by in the editor.
    pub fn word(self) -> &'static str {
        match self {
            Field::Process => "process",
            Field::Path => "path",
            Field::Creator => "creator",
            Field::Ancestor => "ancestor",
            Field::Command => "command",
            Field::User => "user",
            Field::Artifact => "artifact",
            Field::Host => "host",
            Field::Family => "family table",
        }
    }

    /// What it is, for who has not met it.
    pub fn meaning(self) -> &'static str {
        match self {
            Field::Process => "the file name of the program that ran (cmd.exe)",
            Field::Path => "the program with its folders (C:\\Users\\Public\\x.exe)",
            Field::Creator => "the file name of the program that started it",
            Field::Ancestor => "any program above it in the process tree: its creator, the creator of that one...",
            Field::Command => "the command line it ran with",
            Field::User => "the account it ran as",
            Field::Artifact => "the source the row comes from (evtx:4688, prefetch...)",
            Field::Host => "the computer",
            Field::Family => "the process and its creator against a table of who starts what: a line a fact, and the row that breaks one fires",
        }
    }

    pub fn of(word: &str) -> Option<Field> {
        Field::ALL.into_iter().find(|f| f.word() == word.trim().to_ascii_lowercase())
    }

    /// As the sentence of a rule names it.
    fn said(self) -> &'static str {
        match self {
            Field::Process => "the process",
            Field::Path => "its path",
            Field::Creator => "its creator",
            Field::Ancestor => "a process above it",
            Field::Command => "its command line",
            Field::User => "its account",
            Field::Artifact => "its source",
            Field::Host => "its host",
            Field::Family => "the process and its creator",
        }
    }
}

/// How the texts of a condition are held against the field.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Op {
    Is,
    Contains,
    StartsWith,
    EndsWith,
    /// A regular expression, whatever the case of the letters.
    Matches,
    IsNot,
    ContainsNot,
}

impl Op {
    pub const ALL: [Op; 7] = [Op::Is, Op::Contains, Op::StartsWith, Op::EndsWith, Op::Matches, Op::IsNot, Op::ContainsNot];

    pub fn word(self) -> &'static str {
        match self {
            Op::Is => "is",
            Op::Contains => "contains",
            Op::StartsWith => "starts with",
            Op::EndsWith => "ends with",
            Op::Matches => "matches",
            Op::IsNot => "is not",
            Op::ContainsNot => "does not contain",
        }
    }

    pub fn of(word: &str) -> Option<Op> {
        Op::ALL.into_iter().find(|o| o.word() == word.trim().to_ascii_lowercase())
    }

    /// The condition holds when none of its texts does.
    pub fn none(self) -> bool {
        matches!(self, Op::IsNot | Op::ContainsNot)
    }
}

/// One condition: a field, and texts any of which will do (none of which, for the two that
/// say not).
#[derive(Debug, Clone, PartialEq)]
pub struct Cond {
    pub field: Field,
    pub op: Op,
    /// The texts as they are typed: one a line, or with commas between them. A regular
    /// expression is the whole of it.
    pub text: String,
}

impl Cond {
    pub fn new(field: Field, op: Op, text: &str) -> Cond {
        Cond { field, op, text: text.to_string() }
    }

    /// The texts, apart: lower case, nothing empty. Of a table, its lines that say something.
    pub fn values(&self) -> Vec<String> {
        if self.field == Field::Family {
            return self.text.lines().map(|l| l.trim().to_ascii_lowercase()).filter(|l| !l.is_empty() && !l.starts_with('#')).collect();
        }
        if self.op == Op::Matches {
            let t = self.text.trim();
            return if t.is_empty() { Vec::new() } else { vec![t.to_string()] };
        }
        self.text.split(['\n', ',']).map(|v| v.trim().to_ascii_lowercase()).filter(|v| !v.is_empty()).collect()
    }

    /// `its creator is winword.exe, excel.exe or outlook.exe`
    fn said(&self) -> String {
        if self.field == Field::Family {
            let t = Table::of(&self.text);
            return format!(
                "the process and its creator break one of the {} facts of its table of who starts what ({} of who may start a process, {} of what a process may start, {} of what must never start what)",
                t.expected.len() + t.allowed.len() + t.never.len(),
                t.expected.len(),
                t.allowed.len(),
                t.never.len()
            );
        }
        let values = self.values();
        if values.is_empty() {
            return format!("{} {} (nothing yet)", self.field.said(), self.op.word());
        }
        if self.op == Op::Matches {
            return format!("{} matches the pattern {}", self.field.said(), values[0]);
        }
        let join = if self.op.none() { "nor" } else { "or" };
        let listed = match values.len() {
            1 => values[0].clone(),
            n if n <= 4 => format!("{} {} {}", values[..n - 1].join(", "), join, values[n - 1]),
            n => format!("{}, {} {} more", values[..3].join(", "), join, n - 3),
        };
        format!("{} {} {}", self.field.said(), self.op.word(), listed)
    }
}

/// A table of who starts what, as a condition holds it in its text. A line is a fact:
///
/// - `svchost.exe < services.exe, msmpeng.exe`: only these start it;
/// - `lsass.exe > werfault.exe`: it starts only these;
/// - `winword.exe, excel.exe ! cmd.exe, powershell.exe`: none of these ever starts any of those.
///
/// A line that begins with `#` is a note. A row breaks the table when its process and its
/// creator break a line. Only the row of a process start is asked (Security 4688, Sysmon 1,
/// auditd, process accounting): in the row of a crash report or of an antivirus the other
/// program named is not a creator. A row that names no creator breaks nothing, and neither does a
/// process started by one of its own name (`svchost.exe` from `svchost.exe`).
#[derive(Debug, Default, Clone, PartialEq)]
pub struct Table {
    pub expected: Vec<(String, Vec<String>)>,
    pub allowed: Vec<(String, Vec<String>)>,
    pub never: Vec<(Vec<String>, Vec<String>)>,
    /// The lines that are no fact and no note, by their number from 1.
    pub unread: Vec<usize>,
}

impl Table {
    pub fn of(text: &str) -> Table {
        let mut t = Table::default();
        let list = |s: &str| -> Vec<String> { s.split(',').map(|v| v.trim().to_ascii_lowercase()).filter(|v| !v.is_empty()).collect() };
        for (n, line) in text.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let Some(at) = line.find(['<', '>', '!']) else {
                t.unread.push(n + 1);
                continue;
            };
            let (left, right) = (list(&line[..at]), list(&line[at + 1..]));
            if left.is_empty() || right.is_empty() {
                t.unread.push(n + 1);
                continue;
            }
            match &line[at..at + 1] {
                "<" => t.expected.extend(left.into_iter().map(|child| (child, right.clone()))),
                ">" => t.allowed.extend(left.into_iter().map(|parent| (parent, right.clone()))),
                _ => t.never.push((left, right)),
            }
        }
        t
    }

    /// The fact a process and its creator break, in words: nothing when they break none.
    /// Both names in lower case.
    pub fn broken(&self, child: &str, parent: &str) -> Option<String> {
        if parent.is_empty() || child.is_empty() || parent == child {
            return None;
        }
        let has = |list: &[String], name: &str| list.iter().any(|v| v == name);
        if let Some((_, parents)) = self.expected.iter().find(|(c, _)| c == child) {
            if !has(parents, parent) {
                return Some(format!("{} was started by {}: only {} starts it", child, parent, parents.join(" or ")));
            }
        }
        if let Some((_, children)) = self.allowed.iter().find(|(p, _)| p == parent) {
            if !has(children, child) {
                return Some(format!("{} started {}: it starts nothing but {}", parent, child, children.join(", ")));
            }
        }
        if self.never.iter().any(|(parents, children)| has(parents, parent) && has(children, child)) {
            return Some(format!("{} started {}: it has no reason to", parent, child));
        }
        None
    }
}

/// The table of who starts what in Windows, written from the tables of the engine's
/// genealogy (the SANS Hunt Evil poster and Elastic's unusual parent-child rule): the text
/// of the one rule that holds them all.
pub fn windows_family() -> String {
    use crate::hunt::genealogy as g;
    let mut out = String::new();
    out.push_str("# WHO MAY START IT\n# process < the only creators it has\n");
    for (child, parents) in g::EXPECTED_PARENTS {
        out.push_str(&format!("{} < {}\n", child, parents.join(", ")));
    }
    out.push_str("\n# WHAT IT MAY START\n# creator > the only processes it starts\n");
    for (parent, children) in g::ALLOWED_CHILDREN {
        out.push_str(&format!("{} > {}\n", parent, children.join(", ")));
    }
    let shells = g::SHELLS_AND_LOLBINS.join(", ");
    out.push_str("\n# WHAT MUST NEVER START WHAT\n# creators ! processes\n");
    out.push_str(&format!("# Office and document readers\n{} ! {}\n", g::OFFICE_AND_READERS.join(", "), shells));
    out.push_str(&format!("# browsers\n{} ! {}\n", g::BROWSERS.join(", "), shells));
    out.push_str(&format!("# web servers\n{}, tomcat.exe, tomcat9.exe ! {}\n", g::WEB_SERVERS.join(", "), shells));
    out.push_str(&format!("# databases\n{} ! {}\n", g::DATABASES.join(", "), shells));
    out.push_str(&format!("# the print spooler\nspoolsv.exe ! {}\n", shells));
    out.push_str(&format!("# the service manager: a shell as the program of a service\nservices.exe ! {}\n", shells));
    out.push_str(&format!("# WMI: a process asked for through it, often from another machine\nwmiprvse.exe ! {}\n", shells));
    out.push_str(&format!("# the logon screen\n{} ! cmd.exe, powershell.exe, pwsh.exe, taskmgr.exe, explorer.exe\n", g::ACCESSIBILITY.join(", ")));
    out
}

/// Editable starting policy for systemd hosts. Restrictive child lists are
/// deployment-specific, so the complete Linux policy is opt-in.
pub fn linux_family() -> String {
    "# Expected creators on a systemd host
systemd-journald < systemd
systemd-udevd < systemd
systemd-logind < systemd
systemd-resolved < systemd
systemd-timesyncd < systemd
systemd-networkd < systemd
agetty < systemd
sshd-session < sshd
sshd-auth < sshd-session
# Strict cron policy. Add local shells, PAM hooks and mailers before enabling.
cron, crond > sh, bash, dash, sendmail, postdrop, run-parts
# Direct shells warrant investigation. Check server hooks and local exceptions.
nginx, apache2, httpd ! sh, bash, dash, zsh, ksh
systemd-journald, systemd-logind ! sh, bash, dash, zsh, ksh
".to_owned()
}

/// What a rule has to say of a row it fired on beyond its title: the fact of its table the
/// row breaks.
pub fn reason(rule: &Rule, r: &Row) -> Option<String> {
    if !crate::hunt::tree::is_process_start(&r.artifact) {
        return None;
    }
    let (child, parent) = (r.name().to_ascii_lowercase(), crate::hunt::tree::parent_name(&r.parent).to_ascii_lowercase());
    rule.conds.iter().filter(|c| c.field == Field::Family).find_map(|c| Table::of(&c.text).broken(&child, &parent))
}

/// A rule of the analyst's.
#[derive(Debug, Clone, PartialEq)]
pub struct Rule {
    /// Its short name, in capitals: `OFFICE-SHELL`.
    pub id: String,
    /// What it looks for, in a few words.
    pub title: String,
    /// The ATT&CK technique it speaks of, when it speaks of one.
    pub mitre: String,
    pub level: Level,
    /// Why a hit matters, and what else it may be.
    pub why: String,
    pub on: bool,
    pub conds: Vec<Cond>,
}

impl Rule {
    /// The rule as one sentence.
    /// A rule of parent and child: it asks who started the process, or who is above it.
    pub fn kin(&self) -> bool {
        self.conds.iter().any(|c| matches!(c.field, Field::Creator | Field::Ancestor | Field::Family))
    }

    /// It holds a table of who starts what.
    pub fn table(&self) -> bool {
        self.conds.iter().any(|c| c.field == Field::Family)
    }

    pub fn sentence(&self) -> String {
        if self.conds.is_empty() {
            return "It has no condition yet, so it fires on nothing. Add one.".to_string();
        }
        let parts: Vec<String> = self.conds.iter().map(|c| c.said()).collect();
        format!("It fires on a row when {}.", parts.join(", and "))
    }

    /// A rule to start from.
    pub fn blank(n: usize) -> Rule {
        Rule { id: format!("MY-RULE-{}", n), title: "What it looks for".to_string(), mitre: String::new(), level: Level::Medium, why: String::new(), on: true, conds: vec![Cond::new(Field::Process, Op::Is, "")] }
    }

    fn to_json(&self) -> Value {
        json!({
            "id": self.id, "title": self.title, "mitre": self.mitre, "level": self.level.word(), "why": self.why, "on": self.on,
            "when": self.conds.iter().map(|c| json!({ "field": c.field.word(), "op": c.op.word(), "text": c.text })).collect::<Vec<_>>(),
        })
    }

    fn of_json(v: &Value) -> Option<Rule> {
        let text = |key: &str| v.get(key).and_then(Value::as_str).unwrap_or("").to_string();
        let id = text("id");
        if id.trim().is_empty() {
            return None;
        }
        let conds = v.get("when").and_then(Value::as_array).map(|a| {
            a.iter()
                .filter_map(|c| {
                    let field = Field::of(c.get("field")?.as_str()?)?;
                    let op = Op::of(c.get("op")?.as_str()?)?;
                    Some(Cond { field, op, text: c.get("text").and_then(Value::as_str).unwrap_or("").to_string() })
                })
                .collect()
        });
        Some(Rule { id, title: text("title"), mitre: text("mitre"), level: Level::of(&text("level")), why: text("why"), on: v.get("on").and_then(Value::as_bool).unwrap_or(true), conds: conds.unwrap_or_default() })
    }
}

/// The rules as the file keeps them.
pub fn to_text(rules: &[Rule]) -> String {
    // (the rules the window has offered so far: one that comes with a later caarea is added
    // to the file once, and one the analyst deleted does not come back)
    let offered: Vec<String> = starters().into_iter().map(|r| r.id).collect();
    serde_json::to_string_pretty(&json!({ "caarea_rules": 1, "offered": offered, "rules": rules.iter().map(Rule::to_json).collect::<Vec<_>>() })).unwrap_or_default()
}

/// The rules the window came with when it first kept a file, before the file said which
/// it had offered.
const FIRST_OFFERED: [&str; 14] = [
    "OFFICE-SHELL", "WEB-SERVER-SHELL", "ENCODED-POWERSHELL", "DOWNLOAD-CRADLE", "LOLBIN-PROXY", "SCRATCH-FOLDER", "LOG-TAMPERING", "SHADOW-COPIES-DELETED",
    "CREDENTIAL-ACCESS", "DISCOVERY-FROM-A-SHELL", "SERVICE-RUNS-A-SCRIPT", "TASK-CREATED-BY-HAND", "LINUX-REVERSE-SHELL", "LINUX-SCRATCH-FOLDER",
];

/// The rules of a file, with the ones the window comes with that the file was never
/// offered put after them. True when any was.
pub fn with_the_new(text: &str) -> Result<(Vec<Rule>, bool), String> {
    let mut rules = of_text(text)?;
    let v: Value = serde_json::from_str(text).map_err(|e| e.to_string())?;
    let offered: Vec<String> = match v.get("offered").and_then(Value::as_array) {
        Some(a) => a.iter().filter_map(|x| x.as_str().map(str::to_string)).collect(),
        None => FIRST_OFFERED.iter().map(|s| s.to_string()).collect(),
    };
    let before = rules.len();
    for starter in starters() {
        if !offered.contains(&starter.id) && !rules.iter().any(|r| r.id == starter.id) {
            rules.push(starter);
        }
    }
    let added = rules.len() > before;
    Ok((rules, added))
}

/// The rules a file holds. What is not a rule in it is left out.
pub fn of_text(text: &str) -> Result<Vec<Rule>, String> {
    let v: Value = serde_json::from_str(text).map_err(|e| format!("not a file of rules ({})", e))?;
    let rules = v.get("rules").and_then(Value::as_array).ok_or("not a file of rules (no \"rules\" in it)")?;
    Ok(rules.iter().filter_map(Rule::of_json).collect())
}

/// Where the rules are kept between one opening of the window and the next: with the
/// settings of the account, not with a case, since a rule is of use on every case.
pub fn default_file() -> Option<PathBuf> {
    let base = if cfg!(windows) {
        std::env::var_os("APPDATA").map(PathBuf::from)
    } else {
        std::env::var_os("XDG_CONFIG_HOME").map(PathBuf::from).filter(|p| p.is_absolute()).or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))
    }?;
    Some(base.join("caarea").join("rules.json"))
}

pub fn load(file: &Path) -> Result<(Vec<Rule>, bool), String> {
    let text = std::fs::read_to_string(file).map_err(|e| format!("{}: {}", file.display(), e))?;
    with_the_new(&text).map_err(|e| format!("{}: {}", file.display(), e))
}

/// Written whole beside the file and then put in its place, so a write cut short leaves
/// the rules of before.
pub fn save(file: &Path, rules: &[Rule]) -> Result<(), String> {
    let said = |e: std::io::Error| format!("{}: {}", file.display(), e);
    if let Some(dir) = file.parent() {
        std::fs::create_dir_all(dir).map_err(said)?;
    }
    let tmp = file.with_extension("json.tmp");
    std::fs::write(&tmp, to_text(rules)).map_err(said)?;
    std::fs::rename(&tmp, file).map_err(said)
}

/// The rules the window comes with: each one a thing worth hunting, written so that it can
/// be read, changed and fired. They are a place to start, not a verdict.
pub fn starters() -> Vec<Rule> {
    const SHELLS: &str = "cmd.exe, powershell.exe, pwsh.exe, wscript.exe, cscript.exe, mshta.exe, rundll32.exe, regsvr32.exe, bash.exe";
    let rule = |id: &str, title: &str, mitre: &str, level: Level, why: &str, conds: Vec<Cond>| Rule { id: id.to_string(), title: title.to_string(), mitre: mitre.to_string(), level, why: why.to_string(), on: true, conds };
    let c = Cond::new;
    vec![
        rule("OFFICE-SHELL", "An Office program or a reader starts a shell", "T1566.001", Level::High, "A document does not need a command prompt. When Word, Excel or a PDF reader starts one, a macro or an exploit is usually what asked for it. Add-ins and some corporate templates do it too: look at the command line.", vec![c(Field::Creator, Op::Is, "winword.exe, excel.exe, powerpnt.exe, outlook.exe, onenote.exe, msaccess.exe, mspub.exe, acrord32.exe, acrobat.exe, foxitreader.exe"), c(Field::Process, Op::Is, SHELLS)]),
        rule("WEB-SERVER-SHELL", "A web server starts a shell", "T1505.003", Level::High, "The worker of a web server runs the site, not commands. A shell under it is what a web shell looks like. Some sites do call scripts: the account and the command tell them apart.", vec![c(Field::Creator, Op::Is, "w3wp.exe, httpd.exe, nginx.exe, php-cgi.exe, php.exe, tomcat.exe, tomcat9.exe, java.exe"), c(Field::Process, Op::Is, SHELLS)]),
        rule("ENCODED-POWERSHELL", "PowerShell run with an encoded command", "T1059.001", Level::Medium, "-EncodedCommand hides the script in base64. Management tools use it to pass quotes safely; so does nearly every dropper. Decode it before deciding.", vec![c(Field::Process, Op::Is, "powershell.exe, pwsh.exe"), c(Field::Command, Op::Matches, r"-e(nc|ncodedcommand)?\s+[a-z0-9+/=]{20,}")]),
        rule("DOWNLOAD-CRADLE", "A command that fetches something from the network", "T1105", Level::Medium, "One line that downloads and often runs what it downloaded. Installers and update scripts do the same: where it downloads from is the question.", vec![c(Field::Command, Op::Contains, "downloadstring, downloadfile, invoke-webrequest, start-bitstransfer, /transfer, -urlcache, curl http, wget http")]),
        rule("LOLBIN-PROXY", "A Windows program used to run something else", "T1218", Level::Medium, "mshta, regsvr32, rundll32 and their like are signed by Microsoft and will load a script or a library from anywhere they are pointed at.", vec![c(Field::Process, Op::Is, "mshta.exe, regsvr32.exe, rundll32.exe, installutil.exe, msbuild.exe, certutil.exe, wmic.exe"), c(Field::Command, Op::Contains, "http://, https://, scrobj.dll, javascript:, vbscript:, -decode, -urlcache, /i:http, process call create")]),
        rule("SCRATCH-FOLDER", "A program run from a folder anyone can write to", "T1036", Level::Low, "Temp, Public, ProgramData and Downloads are where things land before they are run. Installers unpack there too, so this one is a lead and not a finding: narrow it with the creator or the account.", vec![c(Field::Path, Op::Contains, "\\temp\\, \\users\\public\\, \\programdata\\, \\downloads\\, \\perflogs\\, \\windows\\tasks\\"), c(Field::Artifact, Op::Contains, "4688, sysmon:1")]),
        rule("LOG-TAMPERING", "The logs are cleared or the audit policy changed", "T1070.001", Level::High, "Clearing a log or turning auditing off is done to hide what came before it. Administrators do it rarely, and seldom from a script.", vec![c(Field::Process, Op::Is, "wevtutil.exe, auditpol.exe"), c(Field::Command, Op::Matches, r"\s(cl|clear-log|/set|/clear|/remove)\b")]),
        rule("SHADOW-COPIES-DELETED", "Attempt to remove recovery options", "T1490", Level::High, "Check the process and command for attempts to inhibit recovery. A process start alone cannot confirm deletion.", vec![c(Field::Command, Op::Contains, "delete shadows, shadowcopy delete, wbadmin delete, recoveryenabled no, resize shadowstorage")]),
        rule("CREDENTIAL-ACCESS", "A command that goes after stored credentials", "T1003", Level::High, "LSASS memory, the SAM and NTDS.dit hold the passwords of the machine or the domain. Few legitimate commands name them.", vec![c(Field::Command, Op::Contains, "sekurlsa, lsass, comsvcs.dll, ntds.dit, ntdsutil, save hklm\\sam, save hklm\\security, save hklm\\system, procdump")]),
        rule("DISCOVERY-FROM-A-SHELL", "Who am I, where am I: asked from a shell", "T1033", Level::Low, "The first minutes of a hands-on intrusion look like this. One alone means nothing; several in a row from one session is somebody looking around. Open the logon session of a hit to see them together.", vec![c(Field::Process, Op::Is, "whoami.exe, net.exe, net1.exe, nltest.exe, ipconfig.exe, systeminfo.exe, quser.exe, tasklist.exe, hostname.exe, arp.exe, nslookup.exe"), c(Field::Creator, Op::Is, "cmd.exe, powershell.exe, pwsh.exe")]),
        rule("SERVICE-RUNS-A-SCRIPT", "A new service whose program is a shell or a script", "T1543.003", Level::Medium, "A service is a way to run as SYSTEM and to stay. Real services are programs; one that is a command line is how PsExec-like tools and many implants install themselves.", vec![c(Field::Artifact, Op::Contains, "7045, 4697"), c(Field::Command, Op::Contains, "cmd.exe, cmd /c, powershell, %comspec%, \\temp\\, .bat, .ps1, \\users\\public\\, \\admin$\\")]),
        rule("TASK-CREATED-BY-HAND", "A scheduled task created from the command line", "T1053.005", Level::Low, "schtasks /create is how a task is made without the console. Software installers do it; so does persistence.", vec![c(Field::Process, Op::Is, "schtasks.exe"), c(Field::Command, Op::Contains, "/create")]),
        rule("LINUX-REVERSE-SHELL", "A command that hands a shell to the network", "T1059.004", Level::High, "The shapes of a reverse shell on Linux. Very few scripts have a reason to be written like this.", vec![c(Field::Command, Op::Matches, r"(bash -i|/dev/tcp/|/dev/udp/|nc(at)? .*-e |mkfifo .*nc|pty\.spawn|socat .*exec:)")]),
        // parent and child: what the engine's genealogy looks for, here to read and to change
        rule("BROWSER-SHELL", "A browser starts a shell", "T1189", Level::Medium, "A page that makes the browser run a command is a drive-by or a file opened straight from a download. Browsers do start helpers of their own (updaters, native messaging hosts), and those are not shells.", vec![c(Field::Creator, Op::Is, "chrome.exe, msedge.exe, firefox.exe, iexplore.exe, brave.exe, opera.exe"), c(Field::Process, Op::Is, SHELLS)]),
        rule("DATABASE-SHELL", "A database server starts a shell", "T1505.001", Level::High, "xp_cmdshell, a user-defined function, an injected query: the ways a database is made to run commands. Maintenance jobs do it too, on purpose and at known hours.", vec![c(Field::Creator, Op::Is, "sqlservr.exe, mysqld.exe, postgres.exe, oracle.exe"), c(Field::Process, Op::Is, SHELLS)]),
        rule("SERVICES-STARTS-A-SHELL", "The service manager starts a shell", "T1569.002", Level::Medium, "services.exe starts the programs of services. A shell as the program of a service is how PsExec-like tools and many implants run a command as SYSTEM.", vec![c(Field::Creator, Op::Is, "services.exe"), c(Field::Process, Op::Is, "cmd.exe, powershell.exe, pwsh.exe, mshta.exe, rundll32.exe, regsvr32.exe, wscript.exe, cscript.exe")]),
        rule("UNDER-REMOTE-EXEC", "Anything under PsExec or one of its clones", "T1569.002", Level::High, "The service half of PsExec, PAExec, winexe, RemCom or CSExec is somewhere above this process: it was run from another machine. Administrators use PsExec; attackers moving sideways use it more. This rule looks up the whole line, not only at the creator.", vec![c(Field::Ancestor, Op::Is, "psexesvc.exe, paexec.exe, winexesvc.exe, remcomsvc.exe, csexecsvc.exe")]),
        rule("WMI-STARTS-A-SHELL", "WMI starts a shell", "T1047", Level::Medium, "WmiPrvSE.exe is the creator of what is started through WMI, often from another machine (wmic /node, Invoke-WmiMethod, Impacket's wmiexec). SCCM and monitoring agents do the same all day: the command line tells them apart.", vec![c(Field::Creator, Op::Is, "wmiprvse.exe"), c(Field::Process, Op::Is, SHELLS)]),
        rule("WINRM-STARTS-A-PROCESS", "PowerShell remoting or WinRS starts a process", "T1021.006", Level::Low, "wsmprovhost.exe is the far end of Enter-PSSession and Invoke-Command, winrshost.exe that of winrs: what they start was asked for from another machine. Normal where remoting is how the estate is managed.", vec![c(Field::Creator, Op::Is, "wsmprovhost.exe, winrshost.exe")]),
        rule("SPOOLER-STARTS-A-SHELL", "The print spooler starts a shell", "T1068", Level::High, "spoolsv.exe prints. A shell under it is what PrintNightmare and its relatives leave behind.", vec![c(Field::Creator, Op::Is, "spoolsv.exe"), c(Field::Process, Op::Is, SHELLS)]),
        rule("LOGON-SCREEN-SHELL", "A shell from the logon screen", "T1546.008", Level::High, "Sticky keys, the on-screen keyboard and the other accessibility programs can be started before anyone logs on. One of them, or winlogon itself, starting a shell is the old backdoor of replacing sethc.exe or setting a debugger for it.", vec![c(Field::Creator, Op::Is, "winlogon.exe, utilman.exe, sethc.exe, osk.exe, narrator.exe, magnify.exe, displayswitch.exe, atbroker.exe"), c(Field::Process, Op::Is, "cmd.exe, powershell.exe, pwsh.exe")]),
        rule("SVCHOST-STARTS-A-SHELL", "A service host starts a shell", "T1053.005", Level::Low, "The Task Scheduler lives in a svchost.exe, so every scheduled task that runs a script looks like this. A pointer, not a verdict: read the command line, and look for the task.", vec![c(Field::Creator, Op::Is, "svchost.exe"), c(Field::Process, Op::Is, "cmd.exe, powershell.exe, pwsh.exe, mshta.exe, wscript.exe, cscript.exe, certutil.exe, bitsadmin.exe")]),
        rule("LSASS-STARTS-A-PROCESS", "LSASS starts something", "T1055", Level::High, "lsass.exe starts nothing but the crash reporter. Anything else under it is code running inside the process that holds the credentials.", vec![c(Field::Creator, Op::Is, "lsass.exe"), c(Field::Process, Op::IsNot, "werfault.exe")]),
        rule("SCRIPT-HOST-STARTS-A-SHELL", "A script host or mshta starts a shell", "T1059.005", Level::Medium, "A .js, .vbs or .hta that starts PowerShell or cmd is the second step of most script droppers: the script is the lure, the shell does the work. Logon scripts do it as well, from known shares.", vec![c(Field::Creator, Op::Is, "wscript.exe, cscript.exe, mshta.exe"), c(Field::Process, Op::Is, "cmd.exe, powershell.exe, pwsh.exe, rundll32.exe, regsvr32.exe, certutil.exe, bitsadmin.exe")]),
        rule("LINUX-SERVER-SHELL", "A Linux web or database server starts a shell", "T1505.003", Level::High, "apache2, nginx, php-fpm or a database starting sh, bash, nc, curl or an interpreter: a web shell, or a command injected into the application. CGI sites and health checks do it by design; the command says which.", vec![c(Field::Creator, Op::Is, "apache2, httpd, nginx, php-fpm, mysqld, mariadbd, postgres, tomcat, java"), c(Field::Process, Op::Is, "sh, bash, dash, zsh, ksh, nc, ncat, netcat, socat, python, python2, python3, perl, ruby, curl, wget, telnet, busybox")]),
        rule("CRON-RUNS-FROM-SCRATCH", "cron runs a program from a scratch folder", "T1053.003", Level::High, "A job that runs something out of /tmp, /dev/shm or /var/tmp: persistence for a file that was dropped, not installed.", vec![c(Field::Creator, Op::Is, "cron, crond, anacron, atd"), c(Field::Path, Op::StartsWith, "/tmp/, /dev/shm/, /var/tmp/, /run/user/")]),
        rule("WINDOWS-FAMILY-TREE", "Windows startup and process relationships", "T1036.005", Level::High, "Review unexpected creators, restricted children and sensitive pairs. Check the image, session, configured shell and local service policy. A match alone cannot establish compromise.", vec![c(Field::Family, Op::Is, &windows_family())]),
        rule("LINUX-SCRATCH-FOLDER", "A program run from /tmp or /dev/shm", "T1036", Level::Medium, "Memory-backed and temporary folders are writable by everyone and are emptied on a reboot: a good place to run something that should leave no trace.", vec![c(Field::Path, Op::StartsWith, "/tmp/, /dev/shm/, /var/tmp/, /run/user/")]),
        Rule {
            on: false,
            ..rule("LINUX-FAMILY-TREE", "Linux startup and process relationships (systemd)", "", Level::Medium,
                "For systemd hosts with audit or accounting records. Review the cron allowlist, service units and shell exceptions before enabling.",
                vec![c(Field::Family, Op::Is, &linux_family()), c(Field::Artifact, Op::StartsWith, "linux:")])
        },
    ]
}

/// One hit: a row, and the rule (by its place in the list fired) that fired on it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Hit {
    pub row: usize,
    pub rule: usize,
}

/// A rule made ready to be held against rows.
struct Ready {
    conds: Vec<ReadyCond>,
}

struct ReadyCond {
    field: Field,
    op: Op,
    values: Vec<String>,
    pattern: Option<regex::Regex>,
    table: Option<Table>,
}

/// What is wrong with a rule as it is written, in words: nothing when it can be fired.
pub fn problem(rule: &Rule) -> Option<String> {
    for c in &rule.conds {
        if c.field == Field::Family {
            if let Some(n) = Table::of(&c.text).unread.first() {
                return Some(format!("line {} of the table is no fact: write process < its creators, creator > what it starts, or creators ! what they never start (a note begins with #)", n));
            }
            continue;
        }
        if c.op == Op::Matches {
            if let Some(p) = c.values().first() {
                if let Err(e) = regex::RegexBuilder::new(p).case_insensitive(true).size_limit(1 << 20).build() {
                    let said = e.to_string();
                    return Some(format!("the pattern of {} is not one: {}", c.field.word(), said.lines().last().unwrap_or("").trim()));
                }
            }
        }
    }
    None
}

fn ready(rule: &Rule) -> Option<Ready> {
    let mut conds = Vec::new();
    for c in &rule.conds {
        let values = c.values();
        // a condition with nothing in it asks nothing
        if values.is_empty() {
            continue;
        }
        if c.field == Field::Family {
            conds.push(ReadyCond { field: c.field, op: c.op, values, pattern: None, table: Some(Table::of(&c.text)) });
            continue;
        }
        let pattern = match c.op {
            Op::Matches => Some(regex::RegexBuilder::new(&values[0]).case_insensitive(true).size_limit(1 << 20).build().ok()?),
            _ => None,
        };
        conds.push(ReadyCond { field: c.field, op: c.op, values, pattern, table: None });
    }
    // a rule that asks nothing fires on nothing, not on every row
    if conds.is_empty() {
        return None;
    }
    // what looks at the row alone goes first: the tree costs more
    conds.sort_by_key(|c| c.field == Field::Ancestor);
    Some(Ready { conds })
}

/// The file name of a path as a row gives it (`C:\Windows\explorer.exe (PID: 4120)`).
fn file_name(path: &str) -> &str {
    crate::hunt::tree::file_name(path)
}

fn one(c: &ReadyCond, text: &str) -> bool {
    let hit = match c.op {
        Op::Is | Op::IsNot => c.values.iter().any(|v| text.eq_ignore_ascii_case(v)),
        Op::Contains | Op::ContainsNot => c.values.iter().any(|v| holds(text, v)),
        Op::StartsWith => c.values.iter().any(|v| text.len() >= v.len() && text.is_char_boundary(v.len()) && text[..v.len()].eq_ignore_ascii_case(v)),
        Op::EndsWith => c.values.iter().any(|v| text.len() >= v.len() && text.is_char_boundary(text.len() - v.len()) && text[text.len() - v.len()..].eq_ignore_ascii_case(v)),
        Op::Matches => c.pattern.as_ref().is_some_and(|p| p.is_match(text)),
    };
    hit != c.op.none()
}

fn passes(rule: &Ready, t: &Timeline, i: usize, r: &Row) -> bool {
    rule.conds.iter().all(|c| match c.field {
        Field::Process => one(c, r.name()),
        Field::Path => one(c, r.process.trim().trim_matches('"')),
        Field::Creator => one(c, file_name(&r.parent)),
        Field::Command => one(c, &r.cmd),
        // the account that asked and the one it ran as: either will do (neither, for a "not")
        Field::User if r.target_user.is_empty() => one(c, &r.user),
        Field::User if c.op.none() => one(c, &r.user) && one(c, &r.target_user),
        Field::User => one(c, &r.user) || one(c, &r.target_user),
        Field::Artifact => one(c, &r.artifact),
        Field::Host => one(c, &r.host),
        // (most rows name no creator, and are let go before a letter is copied)
        Field::Family => !r.parent.is_empty() && crate::hunt::tree::is_process_start(&r.artifact) && c.table.as_ref().is_some_and(|t| t.broken(&r.name().to_ascii_lowercase(), &crate::hunt::tree::parent_name(&r.parent).to_ascii_lowercase()).is_some()),
        Field::Ancestor => {
            // the creator the row names, then the processes above it where the tree has them
            let named = file_name(&r.parent);
            let above: Vec<&str> = match t.proc_of(i) {
                Some((h, p)) => t.ancestors(h, p, 12).into_iter().map(|a| t.rows[t.hosts[h].procs[a].row].name()).collect(),
                None => Vec::new(),
            };
            let all = std::iter::once(named).chain(above).filter(|n| !n.is_empty());
            if c.op.none() {
                all.into_iter().all(|n| one(c, n))
            } else {
                all.into_iter().any(|n| one(c, n))
            }
        }
    })
}

/// Fires the rules that are on over every row of the table (of one host, when one is
/// given): each hit a row and the place of its rule in `rules`, in row order. Every core
/// takes its share of the rows.
pub fn fire(rules: &[Rule], t: &Timeline, host: Option<usize>) -> Vec<Hit> {
    fire_where(rules,t,host,|_|true)
}

pub(super) fn fire_where(rules:&[Rule],t:&Timeline,host:Option<usize>,include:impl Fn(f64)->bool+Sync)->Vec<Hit>{
    let made: Vec<(usize, Ready)> = rules.iter().enumerate().filter(|(_, r)| r.on).filter_map(|(i, r)| ready(r).map(|m| (i, m))).collect();
    if made.is_empty() {
        return Vec::new();
    }
    let mut hits: Vec<Hit> = t
        .rows
        .par_iter()
        .enumerate()
        .filter(|(_, r)| host.is_none_or(|h| r.host_ix as usize == h) && include(r.secs))
        .flat_map_iter(|(i, r)| made.iter().filter(move |(_, m)| passes(m, t, i, r)).map(move |(rule, _)| Hit { row: i, rule: *rule }))
        .collect();
    hits.sort_unstable();
    hits
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(process: &str, parent: &str, cmd: &str, artifact: &str) -> Row {
        Row { process: process.into(), parent: parent.into(), cmd: cmd.into(), artifact: artifact.into(), host: "WS".into(), user: "LAB\\bob".into(), secs: 0.0, ..Row::default() }
    }

    #[test]
    fn a_process_under_program_files_x86_is_judged_by_its_own_name() {
        let r = row(r"C:\Program Files (x86)\Microsoft Office\root\Office16\WINWORD.EXE", r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe (PID: 4012)", "", "evtx:4688");
        assert_eq!(r.name(), "WINWORD.EXE");
        assert_eq!(file_name(&r.parent), "msedge.exe");
        assert_eq!(crate::ui::timeline::data_name(&r.parent), "msedge.exe");
    }

    fn table(rows: Vec<Row>) -> Timeline {
        let mut t = Timeline::default();
        t.rows = rows;
        t
    }

    #[test]
    fn a_rule_fires_where_all_its_conditions_hold_whatever_the_case() {
        let t = table(vec![
            row("C:\\Windows\\System32\\cmd.exe", "C:\\Program Files\\Microsoft Office\\WINWORD.EXE", "cmd /c whoami", "evtx:4688"),
            row("C:\\Windows\\System32\\cmd.exe", "C:\\Windows\\explorer.exe", "cmd", "evtx:4688"),
            row("C:\\Windows\\System32\\notepad.exe", "C:\\Program Files\\Microsoft Office\\WINWORD.EXE", "notepad", "evtx:4688"),
            row("C:\\Users\\Public\\x.exe", "C:\\Windows\\explorer.exe (PID: 4120)", "x.exe -EncodedCommand AAAA", "evtx:sysmon:1"),
        ]);
        let rules = starters();
        let hits = fire(&rules, &t, None);
        let named: Vec<(usize, &str)> = hits.iter().map(|h| (h.row, rules[h.rule].id.as_str())).collect();
        assert_eq!(named, [(0, "OFFICE-SHELL"), (0, "WINDOWS-FAMILY-TREE"), (3, "SCRATCH-FOLDER")]);
        // the table is asked of process starts alone: a crash report names a program beside
        // the one that crashed, and that is not its creator
        let other = table(vec![row("C:\\Windows\\System32\\svchost.exe", "C:\\Windows\\System32\\WerFault.exe", "", "wer"), row("C:\\Windows\\System32\\svchost.exe", "C:\\Windows\\System32\\cmd.exe", "", "evtx:sysmon:1")]);
        let family: Vec<Rule> = rules.iter().filter(|r| r.table()).cloned().collect();
        assert_eq!(fire(&family, &other, None), [Hit { row: 1, rule: 0 }]);
        assert_eq!(reason(&family[0], &other.rows[0]), None);
        // a rule that is off does not fire; another host is not looked at
        let mut off = rules.clone();
        off[0].on = false;
        assert_eq!(fire(&off, &t, None).len(), 2);
        assert!(fire(&rules, &t, Some(7)).is_empty());
    }

    #[test]
    fn linux_policy_is_opt_in_and_needs_named_creators_on_linux_starts() {
        let mut rule = starters().into_iter().find(|r| r.id == "LINUX-FAMILY-TREE").unwrap();
        let start = "linux:audit:execve";
        let t = table(vec![
            row("/lib/systemd/systemd-journald", "/sbin/systemd", "", start),
            row("systemd-journald", "PID: 1", "", start),
            row("systemd-journald", "N/A", "", start),
            row("systemd-journald", "1", "", start),
            row("/bin/bash", "/usr/sbin/nginx (PID: 22)", "", start),
            row("bash", "httpd", "", "evtx:sysmon:1"),
            row("bash", "httpd", "", "linux:journal"),
            row("sh", "cron", "", start),
            row("unexpected", "crond", "", start),
            row("systemd-journald", "other", "", "linux:process:pacct"),
        ]);
        assert!(!rule.on);
        assert!(fire(std::slice::from_ref(&rule), &t, None).is_empty());
        rule.on = true;
        let hits = fire(std::slice::from_ref(&rule), &t, None);
        assert_eq!(hits.iter().map(|h| h.row).collect::<Vec<_>>(), [4, 8, 9]);
        assert!(reason(&rule, &t.rows[1]).is_none());
        assert!(reason(&rule, &t.rows[4]).unwrap().contains("nginx"));
    }

    #[test]
    fn each_way_of_holding_a_text_against_a_field() {
        let t = table(vec![row("C:\\Temp\\Tool.EXE", "C:\\Windows\\System32\\svchost.exe", "Tool.exe -Enc QUJDREVGR0hJSktMTU5PUFFSU1Q= /user", "evtx:4688")]);
        let fires = |field: Field, op: Op, text: &str| {
            let rule = Rule { conds: vec![Cond::new(field, op, text)], ..Rule::blank(1) };
            !fire(&[rule], &t, None).is_empty()
        };
        assert!(fires(Field::Process, Op::Is, "other.exe, tool.exe"));
        assert!(!fires(Field::Process, Op::Is, "tool"));
        assert!(fires(Field::Process, Op::IsNot, "cmd.exe, powershell.exe"));
        assert!(!fires(Field::Process, Op::IsNot, "cmd.exe, TOOL.exe"));
        assert!(fires(Field::Path, Op::StartsWith, "d:\\, c:\\temp\\"));
        assert!(fires(Field::Path, Op::EndsWith, ".exe"));
        assert!(!fires(Field::Path, Op::EndsWith, ".dll"));
        assert!(fires(Field::Creator, Op::Is, "svchost.exe"));
        assert!(fires(Field::Command, Op::Contains, "nothing\n/USER"));
        assert!(fires(Field::Command, Op::ContainsNot, "-nop, hidden"));
        assert!(!fires(Field::Command, Op::ContainsNot, "-nop, /user"));
        assert!(fires(Field::Command, Op::Matches, r"-e(nc)?\s+[a-z0-9+/=]{20,}"));
        assert!(!fires(Field::Command, Op::Matches, r"^cmd"));
        assert!(fires(Field::User, Op::Contains, "bob"));
        assert!(fires(Field::Host, Op::Is, "ws"));
        // a condition with nothing in it asks nothing, and a rule that asks nothing fires on nothing
        assert!(!fires(Field::Process, Op::Is, "  ,  "));
        // a pattern that is not one is said, and the rule does not fire
        let bad = Rule { conds: vec![Cond::new(Field::Command, Op::Matches, "(unclosed")], ..Rule::blank(1) };
        assert!(problem(&bad).is_some_and(|p| p.contains("pattern of command")));
        assert!(fire(&[bad], &t, None).is_empty());
    }

    #[test]
    fn a_rule_says_itself_in_a_sentence_and_goes_to_a_file_and_back() {
        let rules = starters();
        assert_eq!(rules[11].sentence(), "It fires on a row when the process is schtasks.exe, and its command line contains /create.");
        assert!(rules[0].sentence().starts_with("It fires on a row when its creator is winword.exe, excel.exe, powerpnt.exe, or 7 more, and the process is "));
        assert_eq!(Rule { conds: Vec::new(), ..Rule::blank(1) }.sentence(), "It has no condition yet, so it fires on nothing. Add one.");
        // every starter can be fired, and has an id of its own
        let ids: std::collections::HashSet<&str> = rules.iter().map(|r| r.id.as_str()).collect();
        assert_eq!(ids.len(), rules.len());
        assert!(rules.iter().all(|r| problem(r).is_none() && ready(r).is_some()));
        assert_eq!(of_text(&to_text(&rules)).unwrap(), rules);
        assert!(of_text("{}").is_err() && of_text("not json").is_err());
        // a file is written whole and read back
        let dir = std::env::temp_dir().join(format!("caarea_rules_{}", std::process::id()));
        let file = dir.join("deep").join("rules.json");
        save(&file, &rules[..3]).unwrap();
        assert_eq!(load(&file).unwrap(), (rules[..3].to_vec(), false));
        // a file of an earlier caarea is offered the rules that came since, once: the ones
        // it was offered and no longer has were deleted, and stay so
        let old = serde_json::to_string(&json!({ "caarea_rules": 1, "rules": rules[..2].iter().map(Rule::to_json).collect::<Vec<_>>() })).unwrap();
        let (now, added) = with_the_new(&old).unwrap();
        assert!(added);
        assert_eq!(now.len(), 2 + rules.len() - FIRST_OFFERED.len());
        assert!(now.iter().any(|r| r.id == "LSASS-STARTS-A-PROCESS") && !now.iter().any(|r| r.id == "DOWNLOAD-CRADLE"));
        assert!(FIRST_OFFERED.iter().all(|id| rules.iter().any(|r| r.id == *id)));
        // parent and child: the rules that ask who started the process
        assert!(rules[0].kin() && !rules[3].kin());
        assert!(rules.iter().filter(|r| r.kin()).count() >= 14);
        // the one that holds the whole table of Windows
        let family = rules.iter().find(|r| r.id == "WINDOWS-FAMILY-TREE").unwrap();
        assert!(family.table() && family.kin());
        let t = Table::of(&family.conds[0].text);
        assert!(t.unread.is_empty());
        assert_eq!((t.expected.len(), t.allowed.len(), t.never.len()), (crate::hunt::genealogy::EXPECTED_PARENTS.len(), crate::hunt::genealogy::ALLOWED_CHILDREN.len(), 8));
        assert!(family.sentence().contains("break one of the"));
        assert_eq!(t.broken("svchost.exe", "services.exe"), None);
        assert_eq!(t.broken("svchost.exe", "svchost.exe"), None, "started by one of its own name");
        assert_eq!(t.broken("svchost.exe", ""), None, "no creator named");
        assert_eq!(t.broken("svchost.exe", "cmd.exe").unwrap(), "svchost.exe was started by cmd.exe: only services.exe or msmpeng.exe starts it");
        assert!(t.broken("cmd.exe", "lsass.exe").unwrap().starts_with("lsass.exe started cmd.exe: it starts nothing but werfault.exe"));
        assert_eq!(t.broken("powershell.exe", "winword.exe").unwrap(), "winword.exe started powershell.exe: it has no reason to");
        assert_eq!(t.broken("notepad.exe", "explorer.exe"), None);
        // a line that is no fact is said, by its number
        let bad = Rule { conds: vec![Cond::new(Field::Family, Op::Is, "# note\nlsass.exe > werfault.exe\nsomething")], ..Rule::blank(1) };
        assert!(problem(&bad).unwrap().starts_with("line 3 "));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
