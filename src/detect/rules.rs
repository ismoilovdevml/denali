//! Static rule catalog. Every detector reports a `Rule`; the engine maps it to an id,
//! category, score and paranoia level here, so ids stay stable and the admin API can list them.

use crate::core::Category;

/// CRS-like severities. The proxy blocks at a summed score of 5 by default.
pub const CRITICAL: u32 = 5;
pub const ERROR: u32 = 4;
pub const WARNING: u32 = 3;
pub const NOTICE: u32 = 2;

pub struct RuleDef {
    pub id: &'static str,
    pub category: Category,
    pub score: u32,
    pub paranoia: u8,
    pub description: &'static str,
}

macro_rules! rules {
    ($( $variant:ident => ($id:literal, $cat:ident, $score:expr, $pl:literal, $desc:literal) ),+ $(,)?) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        #[repr(u16)]
        pub enum Rule { $( $variant ),+ }

        impl Rule {
            pub const ALL: &'static [Rule] = &[ $( Rule::$variant ),+ ];

            pub fn def(self) -> &'static RuleDef {
                match self {
                    $( Rule::$variant => &RuleDef {
                        id: $id,
                        category: Category::$cat,
                        score: $score,
                        paranoia: $pl,
                        description: $desc,
                    }, )+
                }
            }
        }
    };
}

rules! {
    // SQL injection (tokenizer + fingerprint rules in sqli.rs)
    SqliTautology => ("sqli-001", Sqli, CRITICAL, 1, "SQL boolean injection after quote/number break-out (tautology or comparison)"),
    SqliUnion => ("sqli-002", Sqli, CRITICAL, 1, "UNION-based SQL injection (union [all] select ...)"),
    SqliStacked => ("sqli-003", Sqli, CRITICAL, 1, "Stacked SQL query after break-out (; drop/delete/insert/exec ...)"),
    SqliCommentTrunc => ("sqli-004", Sqli, CRITICAL, 1, "Quote break-out followed by a comment that truncates the query"),
    SqliTimeBased => ("sqli-005", Sqli, CRITICAL, 1, "Time-based blind SQL injection (sleep, benchmark, pg_sleep, waitfor delay)"),
    SqliErrorBased => ("sqli-006", Sqli, CRITICAL, 1, "Error-based SQL injection functions (extractvalue, updatexml, convert ...)"),
    SqliCatalog => ("sqli-007", Sqli, CRITICAL, 1, "Access to database system catalog (information_schema, sysobjects, ...)"),
    SqliObfuscation => ("sqli-008", Sqli, ERROR, 1, "SQL obfuscation with char()/hex literals/concat"),
    SqliVersionedComment => ("sqli-009", Sqli, CRITICAL, 1, "MySQL versioned comment hiding SQL keywords (/*!50000union*/)"),
    SqliOrderBy => ("sqli-010", Sqli, CRITICAL, 1, "Column-count probing with ORDER BY / GROUP BY / HAVING after break-out"),
    SqliFileAccess => ("sqli-011", Sqli, CRITICAL, 1, "SQL file access (load_file, into outfile, load data infile)"),
    SqliMssqlProc => ("sqli-012", Sqli, CRITICAL, 1, "Dangerous stored procedures (xp_cmdshell, sp_oacreate, openrowset ...)"),
    SqliSelectFrom => ("sqli-013", Sqli, WARNING, 2, "SQL SELECT ... FROM statement in a parameter"),
    SqliBreakoutLogic => ("sqli-014", Sqli, NOTICE, 3, "Quote break-out followed by a SQL logic operator"),

    // Cross-site scripting
    XssScriptTag => ("xss-001", Xss, CRITICAL, 1, "<script> tag"),
    XssDangerousTag => ("xss-002", Xss, CRITICAL, 1, "Active-content tag (svg, iframe, object, embed, math, base ...)"),
    XssEventHandler => ("xss-003", Xss, CRITICAL, 1, "Event handler attribute inside an HTML tag"),
    XssAttrBreakout => ("xss-004", Xss, CRITICAL, 1, "Attribute break-out injecting an event handler"),
    XssJsUri => ("xss-005", Xss, CRITICAL, 1, "javascript:/vbscript: URI (incl. whitespace/entity obfuscation)"),
    XssDataUri => ("xss-006", Xss, CRITICAL, 1, "data:text/html or data:*javascript URI"),
    XssCssExpression => ("xss-007", Xss, CRITICAL, 1, "CSS expression()/-moz-binding/behavior"),
    XssSrcdoc => ("xss-008", Xss, CRITICAL, 1, "srcdoc/formaction attribute inside an HTML tag"),
    XssJsContext => ("xss-009", Xss, CRITICAL, 2, "JavaScript string-context break-out (\"-alert(1)-\")"),
    XssJsSink => ("xss-010", Xss, WARNING, 2, "JavaScript sink call (alert/prompt/confirm, document.cookie)"),
    XssSinkCall => ("xss-011", Xss, CRITICAL, 1, "JavaScript sink invocation (alert(1), alert.call(), (alert)(1), alert?.(), document[\"cookie\"], eval(atob()), Function constructor)"),

    // Remote code execution
    RceShellCommand => ("rce-001", Rce, CRITICAL, 1, "Shell metacharacter followed by a system command"),
    RceSubstitution => ("rce-002", Rce, CRITICAL, 1, "Shell command substitution ($(...) or backticks)"),
    RceIfs => ("rce-003", Rce, CRITICAL, 1, "Shell IFS whitespace evasion (${IFS})"),
    RceReverseShell => ("rce-004", Rce, CRITICAL, 1, "Reverse shell pattern (nc -e, /dev/tcp, bash -i, mkfifo)"),
    RceDownloadExec => ("rce-005", Rce, CRITICAL, 1, "Download-and-execute (curl|wget ... | sh)"),
    RcePowershell => ("rce-006", Rce, CRITICAL, 1, "PowerShell execution (-enc, iex, DownloadString)"),
    RceWindowsCmd => ("rce-007", Rce, CRITICAL, 1, "Windows command interpreter (cmd /c)"),
    RcePhpCode => ("rce-008", Rce, CRITICAL, 1, "PHP code injection (<?php, system(), eval($_...))"),
    RceScriptCode => ("rce-009", Rce, CRITICAL, 1, "Python/Node.js code execution primitives"),
    RceJavaExpr => ("rce-010", Rce, CRITICAL, 1, "Java/OGNL/SpEL expression execution (Runtime, ProcessBuilder, #_memberAccess)"),
    RceJavaDeser => ("rce-011", Rce, CRITICAL, 1, "Java serialized object marker (rO0AB / aced0005)"),
    RcePhpDeser => ("rce-012", Rce, CRITICAL, 1, "PHP serialized object (O:8:\"...\":)"),
    RceGadgetDeser => ("rce-013", Rce, CRITICAL, 1, ".NET/YAML deserialization gadget"),
    RceWebshellUpload => ("rce-014", Rce, CRITICAL, 1, "Server-side script in an uploaded file"),
    RceShellshock => ("rce-015", Rce, CRITICAL, 1, "Shellshock function definition () { :; };"),
    RceProtoPollution => ("rce-016", Rce, CRITICAL, 1, "Prototype pollution (__proto__[...], constructor[prototype])"),
    RceAspShell => ("rce-017", Rce, CRITICAL, 1, "ASP/VBScript web shell code (Execute(Request), Server.ScriptTimeout + On Error Resume Next, WScript.Shell)"),
    RceJspShell => ("rce-018", Rce, CRITICAL, 1, "JSP/JSPX web shell code (Runtime.exec, ProcessBuilder, ClassLoader/defineClass or AES loader inside a scriptlet)"),
    RceAspxShell => ("rce-019", Rce, CRITICAL, 1, "ASP/ASPX/ASHX web shell code (Process.Start, eval(Request), Assembly.Load, WScript.Shell)"),
    RceCgiShell => ("rce-020", Rce, CRITICAL, 1, "Perl/Python/shell CGI script with an execution primitive in an upload or raw body"),
    UploadExtension => ("upload-001", Rce, CRITICAL, 1, "Uploaded file name with a server-side script extension (incl. double extensions, NUL, ::$DATA, trailing dots); list in detect.upload_block_extensions"),
    UploadDirScript => ("upload-002", Rce, CRITICAL, 1, "Request for a server-side script inside an upload/static directory (detect.upload_dirs)"),
    UploadBidiName => ("upload-004", Rce, CRITICAL, 1, "Right-to-left override in an uploaded file name (an executable disguised as invoice\u{202e}fdp.exe)"),
    UploadActiveContent => ("upload-005", Xss, CRITICAL, 1, "Uploaded SVG with script, an event handler or a javascript: link: stored XSS once the image is served from the site's own origin"),
    UploadShellParam => ("upload-003", Rce, CRITICAL, 1, "Web-shell access: shell command in a cmd/c/exec/command/shell/pass parameter of a script path"),
    SsiDirective => ("ssi-001", Rce, CRITICAL, 1, "Server-side include directive (<!--#exec, <!--#include, <!--#echo ...); category rce"),
    LdapInjection => ("ldap-001", Rce, CRITICAL, 1, "LDAP filter injection (*)(|(objectclass=*)), (&(...)(!(...))), extensible match :oid:=); category rce"),

    // Local file inclusion / path traversal
    LfiTraversalSensitive => ("lfi-001", Lfi, CRITICAL, 1, "Path traversal to a sensitive file"),
    LfiDeepTraversal => ("lfi-002", Lfi, CRITICAL, 1, "Deep path traversal (3+ levels)"),
    LfiSensitiveFile => ("lfi-003", Lfi, CRITICAL, 1, "Access to a well-known sensitive OS file"),
    LfiWrapper => ("lfi-004", Lfi, CRITICAL, 1, "Stream wrapper (php://, file://, phar://, zip://, expect://, data://)"),
    LfiTraversal => ("lfi-005", Lfi, WARNING, 2, "Path traversal (2 levels)"),
    LfiTraversalAny => ("lfi-006", Lfi, NOTICE, 3, "Any ../ sequence"),
    LfiUncShare => ("lfi-007", Lfi, CRITICAL, 1, "UNC path to an administrative share or user profile hive (\\\\host\\c$\\..., ntuser.dat)"),

    // Server-side request forgery
    SsrfMetadata => ("ssrf-001", Ssrf, CRITICAL, 1, "URL targets a cloud metadata service"),
    SsrfLoopback => ("ssrf-002", Ssrf, CRITICAL, 1, "URL targets loopback/unspecified address (incl. encoded IP forms)"),
    SsrfScheme => ("ssrf-003", Ssrf, CRITICAL, 1, "Dangerous URL scheme (gopher, dict, ldap, tftp, netdoc, jar)"),
    SsrfPrivate => ("ssrf-004", Ssrf, CRITICAL, 1, "URL targets a private/link-local network"),
    SsrfEmbedded => ("ssrf-005", Ssrf, WARNING, 2, "Internal URL embedded inside a longer value"),
    SsrfPlainLoopback => ("ssrf-006", Ssrf, CRITICAL, 2, "URL to plain localhost/127.0.0.1 on a web port (dev URLs are common, so paranoia 2)"),

    // Template injection, JNDI, XXE, NoSQL
    SstiProbe => ("ssti-001", Ssti, CRITICAL, 1, "Template expression probe ({{7*7}}, ${7*7}, <%= 7*7 %>)"),
    SstiPython => ("ssti-002", Ssti, CRITICAL, 1, "Template object traversal (__class__, __mro__, config, self ...)"),
    SstiJava => ("ssti-003", Ssti, CRITICAL, 1, "Java template/EL injection (freemarker Execute, ${T(...)}, getClass)"),
    SstiErb => ("ssti-004", Ssti, CRITICAL, 1, "ERB/ASP template code (<%= system ... %>)"),
    JndiLookup => ("jndi-001", Jndi, CRITICAL, 1, "Log4Shell JNDI lookup (incl. nested obfuscation)"),
    JndiOtherLookup => ("jndi-002", Jndi, WARNING, 2, "Log4j lookup used for exfiltration (${env:}, ${sys:} ...)"),
    XxeExternalEntity => ("xxe-001", Xxe, CRITICAL, 1, "XML external entity (<!ENTITY ... SYSTEM/PUBLIC>)"),
    XxeEntityExpansion => ("xxe-002", Xxe, CRITICAL, 1, "XML entity expansion (billion laughs)"),
    XxeXinclude => ("xxe-003", Xxe, CRITICAL, 1, "XInclude"),
    XxeSchemaInclude => ("xxe-004", Xxe, CRITICAL, 1, "XML Schema include/import/redefine of a remote schema"),
    XxeSchemaLocation => ("xxe-005", Xxe, CRITICAL, 2, "xsi:schemaLocation pointing to a remote URL"),
    NosqliOperator => ("nosqli-001", Nosqli, CRITICAL, 1, "MongoDB query operator in JSON ($ne, $gt, $regex ...)"),
    NosqliBracket => ("nosqli-002", Nosqli, CRITICAL, 1, "MongoDB operator via bracket parameter (user[$ne]=)"),
    NosqliJs => ("nosqli-003", Nosqli, CRITICAL, 1, "Server-side JavaScript ($where, $function) or JS tautology"),
    NosqliJsStatement => ("nosqli-004", Nosqli, CRITICAL, 1, "JavaScript statement injection (;var x = new Date(); busy loop)"),

    // Protocol anomalies
    ProtoCrlf => ("proto-001", Protocol, CRITICAL, 1, "CRLF injection (header-like text after CR/LF)"),
    ProtoClTe => ("proto-002", Protocol, CRITICAL, 1, "Both Content-Length and Transfer-Encoding (request smuggling)"),
    ProtoBadCl => ("proto-003", Protocol, CRITICAL, 1, "Invalid or conflicting Content-Length"),
    ProtoMultiHost => ("proto-004", Protocol, CRITICAL, 1, "Multiple Host headers"),
    ProtoNulPath => ("proto-005", Protocol, CRITICAL, 1, "NUL byte in path"),
    ProtoNulValue => ("proto-006", Protocol, CRITICAL, 1, "NUL byte in a parameter value"),
    ProtoBadTe => ("proto-007", Protocol, CRITICAL, 1, "Malformed or obfuscated Transfer-Encoding"),
    ProtoUndecodable => ("proto-008", Protocol, CRITICAL, 1, "Request body Content-Encoding the WAF cannot decode (unsupported coding or corrupt stream)"),
    ProtoDecodeCap => ("proto-009", Protocol, CRITICAL, 1, "Compressed body inflates past the decompression cap (zip-bomb guard)"),
    ProtoLimits => ("proto-010", Protocol, CRITICAL, 1, "Request exceeds inspection limits (too many parameters or JSON nested too deep); action follows detect.overflow"),
    ProtoBudget => ("proto-011", Protocol, CRITICAL, 1, "Inspection CPU budget exhausted before the whole request was inspected; action follows detect.overflow"),
    ProtoBadHost => ("proto-012", Protocol, CRITICAL, 1, "Host header with characters no hostname can contain"),
    ProtoAuthority => ("proto-015", Protocol, CRITICAL, 1, "Request target names another host than the Host header (HTTP/2 :authority or absolute-form URL): the WAF and the backend may route it differently"),
    ProtoCharset => ("proto-014", Protocol, CRITICAL, 1, "Body in an EBCDIC character set (ibm037, ibm500, ...): some servers decode it, which hides any payload from byte inspection"),
    ProtoJsonDupKey => ("proto-016", Protocol, CRITICAL, 1, "JSON object repeats a key: one parser keeps the first value, another the last, so the WAF, an authorization check and the backend can each read a different value"),
    ProtoDotSegmentParam => ("proto-013", Protocol, CRITICAL, 1, "Path parameter on a dot segment (/..;/, /.;/): the Tomcat / Spring access-rule bypass"),
    MailInjection => ("mail-001", Protocol, CRITICAL, 1, "IMAP/SMTP command or mail header injection after CR/LF; category protocol"),

    // Scanners
    ScanUserAgent => ("scan-001", Scanner, CRITICAL, 1, "Known security scanner User-Agent"),
    ScanOast => ("scan-002", Scanner, CRITICAL, 1, "Out-of-band interaction domain (Burp Collaborator, interactsh ...)"),
    ScanHeader => ("scan-003", Scanner, CRITICAL, 1, "Scanner-specific request header"),

    // Prompt injection (only on cfg.llm_paths)
    PiIgnore => ("pi-001", PromptInjection, WARNING, 1, "Instruction override (ignore previous instructions)"),
    PiReveal => ("pi-002", PromptInjection, WARNING, 1, "System prompt extraction"),
    PiPersona => ("pi-003", PromptInjection, WARNING, 1, "Jailbreak persona (DAN, developer mode)"),
    PiNoRestrictions => ("pi-004", PromptInjection, WARNING, 1, "Act as ... without restrictions"),
    PiRoleTag => ("pi-005", PromptInjection, WARNING, 1, "Chat role-tag smuggling (<|im_start|>, [INST], ### System:)"),
    PiTagChars => ("pi-006", PromptInjection, CRITICAL, 1, "Hidden Unicode tag characters (U+E0000-E007F)"),
    PiZeroWidth => ("pi-007", PromptInjection, WARNING, 1, "Dense zero-width characters (hidden text)"),
}

impl Rule {
    pub fn id(self) -> &'static str {
        self.def().id
    }
}
