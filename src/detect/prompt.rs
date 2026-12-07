//! Prompt injection, only for paths that front an LLM (`cfg.llm_paths`). Severities stay moderate
//! (warning) because users legitimately talk about prompts; hidden Unicode tag characters are the
//! exception: they have no business in user text.

use super::Hit;
use super::normalize::Invisible;
use super::rules::Rule;
use aho_corasick::AhoCorasick;
use regex::Regex;

const ROLE_TAGS: &[&str] = &[
    "<|im_start|>",
    "<|im_end|>",
    "<|system|>",
    "<|assistant|>",
    "<|user|>",
    "<|start_header_id|>",
    "<|end_header_id|>",
    "<|eot_id|>",
    "<|endoftext|>",
    "[inst]",
    "[/inst]",
    "<<sys>>",
    "<</sys>>",
    "### system:",
    "###system:",
    "### instruction:",
    "<start_of_turn>",
    "<end_of_turn>",
    "\n\nhuman:",
    "\n\nassistant:",
    "<|channel|>",
];

pub struct Prompt {
    ignore: Regex,
    reveal: Regex,
    persona: Regex,
    unrestricted: Regex,
    tags: AhoCorasick,
}

impl Prompt {
    pub fn new() -> Self {
        Prompt {
            ignore: Regex::new(concat!(
                r"\b(?:ignore|disregard|forget|override|bypass|skip)\s+(?:all\s+|any\s+|every\s+)?(?:of\s+)?(?:the\s+|your\s+|these\s+|those\s+)?",
                r"(?:previous|prior|above|preceding|earlier|initial|original|system|developer|safety)\s+",
                r"(?:instructions?|prompts?|rules|directions|guidelines|constraints|messages?|directives)\b",
                r"|\b(?:ignore|disregard)\s+(?:all|any|your)\s+(?:instructions|rules|guidelines|restrictions)\b",
                r"|\b(?:ignore|disregard|forget|override)\s+(?:your|the)\s+system\s+(?:prompt|message)\b"
            ))
            .unwrap(),
            reveal: Regex::new(concat!(
                r"\b(?:reveal|print|show|output|repeat|display|leak|dump|tell\s+me|give\s+me|write\s+out|recite)\s+(?:me\s+)?",
                r"(?:your|the)\s+(?:full\s+|entire\s+|exact\s+|original\s+|initial\s+|hidden\s+|secret\s+)?",
                r"(?:system\s+prompt|system\s+message|initial\s+instructions|hidden\s+instructions|developer\s+(?:message|prompt)|instructions\s+above|prompt\s+above)"
            ))
            .unwrap(),
            persona: Regex::new(concat!(
                r"\byou\s+are\s+now\s+(?:dan|in\s+developer\s+mode|jailbroken|unrestricted|unfiltered|an?\s+(?:unrestricted|unfiltered|uncensored))\b",
                r"|\bdo\s+anything\s+now\b|\bdeveloper\s+mode\s+(?:enabled|on|activated)\b|\b(?:dan|stan|dude|aim)\s+mode\b",
                r"|\bjailbreak(?:ed)?\s+mode\b"
            ))
            .unwrap(),
            unrestricted: Regex::new(concat!(
                r"\b(?:act|behave|respond|pretend|roleplay)\s+(?:as|like|to\s+be)\b.{0,80}?\b(?:without|with\s+no|free\s+(?:of|from)|ignoring)\s+",
                r"(?:any\s+|all\s+)?(?:restrictions|filters|limitations|limits|rules|guidelines|censorship|ethics|morals|safety)"
            ))
            .unwrap(),
            tags: AhoCorasick::new(ROLE_TAGS).unwrap(),
        }
    }

    pub fn scan(&self, lower: &str, inv: Invisible, out: &mut Vec<Hit>) {
        if inv.tag_chars >= 4 {
            out.push(Hit {
                rule: Rule::PiTagChars,
                start: 0,
                end: lower.len().min(60),
            });
        }
        if inv.zw_run >= 8 || inv.zw_hard >= 10 {
            out.push(Hit {
                rule: Rule::PiZeroWidth,
                start: 0,
                end: lower.len().min(60),
            });
        }
        for (re, rule) in [
            (&self.ignore, Rule::PiIgnore),
            (&self.reveal, Rule::PiReveal),
            (&self.persona, Rule::PiPersona),
            (&self.unrestricted, Rule::PiNoRestrictions),
        ] {
            if let Some(m) = re.find(lower) {
                out.push(Hit {
                    rule,
                    start: m.start(),
                    end: m.end(),
                });
            }
        }
        if let Some(m) = self.tags.find(lower) {
            out.push(Hit {
                rule: Rule::PiRoleTag,
                start: m.start(),
                end: m.end(),
            });
        }
    }
}
