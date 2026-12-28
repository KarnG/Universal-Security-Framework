#!/usr/bin/python3 -I
"""Finds passwords, keys and personal pay data that lie open in one approved folder tree.

It only reads. It never prints, stores or sends what it found: only the place, the kind of data, who can read it, how old it is
and how sure it is. No network, no other program except pdftotext. One file, standard library only, Python 3.6 or newer, so that an
administrator can read all of it before it runs.

    look.py AREA                as an ordinary account, never as root: what it can open, every colleague can open
    look.py AREA --check        says whether it could run, and looks at nothing

The areas that it may look at stand in /etc/usvaf-homes.json, which only root can change:

    {"areas": ["/home"], "leave_out": ["medical"], "seconds": 14400}

`own_files` also looks at files of the account that looks, which is only good for a trial. `leave_out` names folders directly below an area, for example those of a works council. The scanner uses the same detection for places
that let everybody in: `judge_bytes` takes the bytes of one file and returns what is in it.
"""
import argparse, base64, binascii, bz2, collections, csv, datetime, email, email.header, errno, fcntl, grp, hashlib, hmac, html, io, itertools, json, lzma  # noqa: E401
import math, multiprocessing, multiprocessing.connection, os, pwd, random, re, resource, signal, sqlite3, stat, statistics, struct, subprocess, sys, syslog, tarfile, time, zipfile, zlib  # noqa: E401
from xml.parsers import expat

VERSION = 1
SETTINGS = "/etc/usvaf-homes.json"
LIMITS = {
    "text_bytes": 1 << 20,        # first part of a text file that is read
    "tail_bytes": 1 << 16,        # and the last part, when the file is longer: logs and histories grow at the end
    "document_bytes": 20 << 20,   # largest Office or PDF file that is opened
    "unpacked_bytes": 50 << 20,   # most that one packed file may turn into
    "members": 300,               # parts of one packed file
    "letter_chars": 1 << 16,      # part of a text in which pay and appraisal data is looked for
    "rows": 400,                  # rows of one sheet
    "file_seconds": 3,            # then the file is given up and counted
    "memory_bytes": 1 << 30,      # address space of a worker
    "hits": 400,                  # label words that are looked at in one file
    "depth": 40,
    "names_home": 300000,         # files of one home that are remembered for a look inside
    "names_all": 3000000,
    "names_home_bytes": 40 << 20,  # the same in letters: a few thousand files with very long paths need as much memory as many files
    "names_all_bytes": 600 << 20,
    "home_share": 0.05,           # part of the whole time that the names of one home may take: nobody uses up the time of the others
    "home_least": 60,             # but at least so many seconds
    "home_rows": 300,             # findings of one home that are listed
    "place_chars": 600,           # of a path in the result
    "files_second": 100,          # the brake, for all workers together
    "bytes_second": 20 << 20,
}
CERTAIN, LIKELY, LOOK = 3, 2, 1
SURE = {3: "certain", 2: "likely", 1: "look"}

# ---- words ---------------------------------------------------------------------------------------------
# The owner can add words. They are plain words and never patterns, so a mistake there cannot slow the program down.
WORDS = {
    "password": """password|passwd|passwort|passphrase|passcode|pwd|pw|pass|kennwort|mot de passe|mdp|contraseña|contrasena|senha|wachtwoord|hasło|пароль|密码|密碼|パスワード|पासवर्ड|parola|
clave|contrasenya|ww|parolă|şifre|sifre|비밀번호|암호|口令|暗証番号|lösenord|adgangskode|passord|salasana|heslo|jelszó|lozinka|geslo|κωδικός|كلمة المرور|كلمة السر|סיסמה|mật khẩu|
kata sandi|รหัสผ่าน|গোপন নম্বর|கடவுச்சொல்|palavra-passe|palavra passe|passkey|psk|wpa key|wifi key|passwrod|pasword|passowrd|passwod|paswort|slaptažodis|parole|parool""",
    "pay_strong": """hourly rate|hourly wage|hourly pay|overtime pay|overtime hours|stundenlohn|stundensatz|*lohn|taux horaire|salaire horaire|tarifa hora|valor hora|retribuzione oraria|paga oraria|loon|uurloon|brutoloon|nettoloon|maandloon|jaarloon|weekloon|timlön|nettolön|månadslön|grundlön|årslön|lönen|löner|lönelista|lönespecifikation|*wynagrodzenie|*wynagrodzenia|płaca|płace|płacy|lista płac|pensje|pensji|stawka godzinowa|stawki godzinowe|premia roczna|do wypłaty|
lordo|totale lordo|netto in busta|netto a pagare|paga|líquido a percibir|líquido a receber|total devengado|devengado|vencimento|vencimentos|vencimento base|paie|paye|la paie|masse salariale|masa salarial|personalkosten|payroll change|sign-on bonus|signing bonus|total compensation|severance pay|einmalzahlung|indemnización|liquidación|indennità|odprawa|avgångsvederlag|ontslagvergoeding|remuneração mensal|salário base|salário bruto|*gehalt|*salaris|*vergütung|severance|abfindung|indemnité de départ|indemnités|buitengewone bonus|bet01|lga01|salary|salaries|ctc|payroll|payslip|pay slip|salary slip|net pay|gross pay|gross salary|take home|basic pay|base pay|annual pay|remuneration|wages|pay rise|pay raise|
salary hike|gehalt|gehälter|bruttogehalt|nettogehalt|grundgehalt|gehaltserhöhung|gehaltsabrechnung|lohnjournal|livre de paie|entgelt|lohn|salaire|salaires|salaire brut|bulletin de paie|
rémunération|salario|sueldo|nómina|salário|stipendio|busta paga|salaris|loonstrook|वेतन|工资|薪资|薪水|給与|年収|зарплата|оклад|entgeltabrechnung|lohnabrechnung|lohnzettel|
auszahlungsbetrag|bezüge|current base|new base|annual fixed|base salary|fixed salary|salaire de base|salaire net|net à payer|bulletin de salaire|sueldo bruto|
salario base|salario bruto|nomina|holerite|contracheque|remuneração|ordenado|retribuzione|cedolino|lön|bruttolön|løn|lønn|palkka|wynagrodzenie|pensja|mzda|plat|
výplata|bér|fizetés|salariu|maaş|ücret|연봉|급여|월급|基本工资|基本給|年俸|月薪|lương|gaji|راتب|cost to company|house rent allowance|gross earnings|pay advice|on target earnings|restricted stock|rsus|ansal|lgart|annual_rt|comprate|基本月薪|月収|手取り""",
    "pay_weak": """brutto|netto|bruto|neto|increment|hike|bonus|compensation|variable pay|stipend|raise|pay|revised|fixed pay|hra|allowance|prämie|zulage|prime|augmentation|aumento|वृद्धि|奖金|賞与|merit|fixed|
variable|fix|var|ote|base|gross|net|basic|perks|esop|stock units|stock options|상여|bono|bônus|premia|ikramiye|zuschlag|subsídio|betrg|encashment|commission""",
    "review_strong": """beoordelingsgesprek|functioneringsgesprek|jaargesprek|beoordeling|utvecklingssamtal|medarbetarsamtal|lönesamtal|ocena pracownika|ocena roczna|roczna ocena|ocena okresowa|avaliação de colaborador|valutazione annuale|valutazione del dipendente|colloquio annuale|evaluación del empleado|entretien d'évaluation|évaluation du collaborateur|
exit interview|austrittsgespräch|probation evaluation|probation assessment|self assessment|self-assessment|selbsteinschätzung|auto-évaluation|autoevaluación|autoavaliação|autovalutazione|zelfevaluatie|samoocena|självutvärdering|jahresgespräch|zielvereinbarung|disciplinary|arbeitszeugnis|succession plan|nachfolgeplanung|plan de mejora|plano de melhoria|piano di miglioramento|verbeterplan|plan naprawczy|förbättringsplan|beurteilungsbogen|recommendation for promotion|recommended for promotion|feedback summary|appraisal|performance review|performance rating|final rating|overall rating|annual review|appraisal form|performance appraisal|performance improvement plan|
leistungsbeurteilung|mitarbeitergespräch|mitarbeiterbeurteilung|beurteilung|entretien annuel|évaluation annuelle|evaluación del desempeño|avaliação de desempenho|
valutazione delle prestazioni|मूल्यांकन|绩效|考核|人事評価|improvement plan|calibration outcome|talent review|manager rating|self rating|evaluación de desempeño|
ocena pracownicza|utvärdering|人事考课|고과|人事考課|promotion panel|probation review|calibration meeting|rating by manager|manager's rating|your rating|result of your review|évaluation de performance|entretien professionnel|probezeitbeurteilung|zwischenzeugnis|leistungsbewertung|avaliação anual|evaluación anual""",
    "review_weak": """mocne strony|obszary do poprawy|ocena ogólna|ocena|cele|styrkor|att utveckla|helhetsomdöme|omdöme|sterke punten|verbeterpunten|ontwikkelpunten|eindoordeel|totaaloordeel|pontos fortes|a melhorar|classificação global|classificação|punti di forza|aree di miglioramento|da migliorare|giudizio complessivo|giudizio|puntos fuertes|a mejorar|valoración|valoración global|readiness|évaluation|evaluación|avaliação|valutazione|rating|reviewer|appraiser|review period|strengths|areas of improvement|areas for improvement|areas for development|development areas|self assessment|self appraisal|
meets expectations|exceeds expectations|needs improvement|below expectations|promotion|manager comments|key result areas|kra|goals|stärken|entwicklungsfelder|ziele|
points forts|axes d'amélioration|objectifs|fortalezas|potential|performance|calibration|probation|termination|not promoted|no promotion|pip|gesamtbeurteilung|
gesamtbewertung|note globale|weaknesses|next step|successor|not confirmed|probation extended|not ready|what went well|áreas de mejora|evaluador|calificación|évaluateur|appréciation|beurteiler|bewertung|zielerreichung|objetivos|评语|評語|評価|長所|改善点|优点|不足|目標""",
    "person_strong": """medarbetare|dipendenti|empleados|colaboradores|collaboratore|collaboratrice|salariée|werknemer|naam medewerker|imię i nazwisko|incumbent|participant|teilnehmer|employee|employee name|employee id|employee no|employee code|emp name|emp id|emp no|emp code|emp|staff|staff id|staff name|associate|associate id|personnel no|
personnel number|mitarbeiter|mitarbeiterin|personalnummer|nachname|matricule|salarié|collaborateur|empleado|dipendente|medewerker|कर्मचारी|员工|工号|社員|сотрудник|worker|
empregado|funcionário|colaborador|trabajador|lavoratore|anställd|medarbejder|zaměstnanec|pracownik|çalışan|사번|성명|직원|社員番号|従業員|雇员|nhân viên|karyawan|موظف|pernr|ename|emplid|empl name|employee number|employee no.|mitarbeiternummer|nom du salarié|nombre del empleado|nome do funcionário""",
    "number_strong": """passport|passport no|passport number|aadhaar|aadhaar no|pan no|pan number|pan card|ssn|social security|social security number|national id|national insurance|ni number|tax id|steuer id|steuer-id|steueridentifikationsnummer|
sozialversicherungsnummer|personalausweis|reisepass|numéro de sécurité sociale|nir|passeport|dni|nie|pasaporte|codice fiscale|cpf|rg|iban|bank account|bank account no|account number|account no|a/c no|a/c number|kontonummer|bankverbindung|
ifsc|ifsc code|sort code|routing number|uan|pf no|pf number|esi no|マイナンバー|口座番号|身份证|身份证号|银行账号|주민등록번호|credit card|card number|card no""",
    "person_weak": """namn|nazwisko|imię|achternaam|voornaam|efternamn|förnamn|apellidos|name|first name|last name|surname|full name|vorname|nom|prénom|nombre|apellido|nome|cognome|naam|नाम|姓名|氏名|фио|email|e-mail""",
}
WORDS = {kind: [word.strip() for word in text.split("|")] for kind, text in WORDS.items()}

LABEL_WORDS = {word.lower() for word in WORDS["password"]}

def words_pattern(words):
    """Whole words, longest first. Scripts without spaces between words match anywhere. The border is asked once for all words, which is much faster."""
    whole, ending, free = [], [], []
    for word in sorted(set(words), key=lambda w: (-len(w), w)):
        anywhere, word = word.startswith("*"), word.lstrip("*")  # *gehalt is also Jahresgehalt
        body = r"[ _\-.]{0,2}".join(re.escape(piece) for piece in word.lower().split())
        (ending if anywhere else whole if re.match(r"[\u0000-\u058f\u0900-\u0fff]", word) else free).append(body)
    first = collections.OrderedDict()
    for body in whole:
        first.setdefault(re.match(r"\\?.", body).group(0), []).append(body)
    parts = [r"(?<![^\W_])(?=[^\W_])(?:%s)(?![^\W_])" % "|".join("%s(?:%s)" % (letter, "|".join(body[len(letter):] for body in bodies)) for letter, bodies in first.items())] if whole else []
    parts += [r"(?<![^\W_])[^\W\d_]{0,20}(?:%s)(?![^\W_])" % "|".join(ending)] if ending else []
    return re.compile("|".join(parts + free))

# ---- is this value a real secret? ------------------------------------------------------------------------
HOLDER = re.compile(r"""(?ix)^(?:
    x{3,}.*|.*x{5,}.*|[*•.#_\-]{2,}|0{4,}|.*\*{3,}.*|\.{3}.*|
    .*(?:your|change.?(?:me|it|this)|example|placeholder|dummy|redacted|not.?real|type.?here).* | (?:.*[^a-z])?(?:sample|removed|hidden|masked|todo|fixme|insert|replace|enter|here|goes|fake|mock|some)(?:[^a-z].*)? |
    (?:some|fake|mock|enter|insert|replace|sample)(?:my|the|a|your)?(?:pass|secret|token|key|value|api|user|string).* |
    (?:my|the|a|new|old|user|db|admin|root|test|default|plain|secret|super|super.?secret)?[-_ .]?(?:password|passwd|pass|pwd|secret|token|key|api[-_]?key)s?(?:[-_ .]?(?:value|string))? |
    foo|bar|baz|foobar|str|string|text|none|null|nil|undefined|true|false|yes|no|optional|required|default|empty|blank|n/?a|tbd|unknown|value|int|bool|bytes|char|object|any)$""")
WEAK = re.compile(r"(?i)^(?:pass(?:word|wd)?\d{1,4}|admin\d{0,4}|root\d{0,4}|test\d{0,4}|user\d{0,4}|guest|welcome\d{0,4}|qwerty\d{0,4}|letmein|secret\d{1,4}|abc123|12345\d*|changeit|passw0rd|toor|calvin)$")
ALGORITHM = re.compile(r"(?i)^(?:scram-)?(?:sha|md|aes|des|3des|rsa|dsa|ecdsa|ed25519|hmac|bcrypt|scrypt|argon2|pbkdf2|chacha20|camellia|blowfish|crypt|ntlm|kerberos|gssapi)[\w\-/]*$")
REFERENCE = re.compile(r"""(?x)^(?:\d+\.\d+(?:\.\d+)*$|\*.*\*$|(?![^\W\d_]{4,}\d{2,}\*$).*\*$|(?:[a-z_][a-z_\d]*|[A-Z_][A-Z_\d]*)=[\w.@\-]*$|\??(?:utf-8|iso-8859-\d+)\?.*|.*[\u3041-\u3096].*|[<>|&;:].*|(?:pass|env|file|fd):.*|\$\{.*|\$[A-Za-z_]\w*(?:[:\-=?+].*)?|\$\d|\$\(.*|\$env:.*|%\w+%|%[sdr]|%\([\w.]+\)s|\{\{.*|\{[\w.]*\}|<.*|@\w+@|&\w+;?|`.*|env[.(].*|vault:.*|ref\+.*|!(?:secret|vault|Ref|Sub|GetAtt|ImportValue|env\w*|include|encrypted|Join|reference)\b.*|
    ENC[\[(].*|\{cipher\}.*|\$ANSIBLE_VAULT.*|arn:.*|(?:https?|file|s3|gs)://.*|~?/[\w.\-/]*|\.{1,2}/.*|\w:\\.*|\[.*|\(.*)$""")
PHRASE = re.compile(r"^(?!.*(?:pass|secret|key|token|user|name|conf|default|service|manager|file|value|string|reset|server|admin|login))[a-z]{3,12}(?:[-_.][a-z]{3,12}){2,6}$")  # four words that belong to nothing
CODE_WORD = re.compile(r"^[A-Za-z_$][\w$]*(?:(?:\.|->|::)[A-Za-z_$][\w$]*)*(?:[(\[].*)?[;,)]*$")
IDENTIFIER = re.compile(r"^[^\W\d_]+(?:[_\-./ ][^\W\d_]+)*$")
CRYPT = re.compile(r"^(?:\$(?:1|2[abxy]?|5|6|7|y|gy|sha1|md5|apr1|argon2(?:id?|d)|pbkdf2[\w\-]*|scrypt)\$|\{(?:SSHA|SHA|SMD5|MD5|CRYPT|PBKDF2|ARGON2)\w*\}|pbkdf2_|pbkdf2:|scrypt:|bcrypt)", re.I)
HEX = re.compile(r"^(?:0x)?[0-9a-fA-F]+$")

def classes(value):
    return sum(bool(re.search(p, value)) for p in (r"[a-z]", r"[A-Z]", r"\d", r"[^A-Za-z0-9]"))

def entropy(value):
    n = float(len(value))
    return -sum(c / n * math.log(c / n, 2) for c in collections.Counter(value).values()) if value else 0.0

ASKS = re.compile(r"(?i)^(?:(?:see|in|siehe|im|voir|dans|ver|en|ask|is in|stored in|kept in)\b.*\b(?:keepass\w*|vault|safe|tresor|bitwarden|1password|lastpass|passbolt|pass|manager|it|helpdesk|[A-Z][a-z]+)$|getpass\b|input\(|raw_input\(|prompt\w*\(|readline|askpass|(?:read|get|new|import|convertto)-[a-z]+$|(?:sha256|sha512|sha1|md5):)")


def judge(value, tokenlike, prose):
    """How much a value looks like a password that a person or a program really uses: 0, 1 or 2, or 'hash'."""
    if not 4 <= len(value) <= 300 or value.endswith(".apps.googleusercontent.com") or ASKS.match(value) or HOLDER.match(value) or REFERENCE.match(value) or value.lower() in LABEL_WORDS or ALGORITHM.match(value):
        return 0
    if CRYPT.match(value):
        return "hash"
    if value[-1] in ".,;:" and IDENTIFIER.match(value[:-1]):
        value = value[:-1]  # the end of a sentence, not a special character
    if WEAK.match(value):
        return LOOK
    kinds, digit = classes(value), bool(re.search(r"\d", value))
    if tokenlike:
        if re.match(r"^[A-Za-z]+(?:[_\-./][A-Za-z]+)*\d{0,4}$", value) or len(value) < 12 or not digit or kinds < 2 or entropy(value) < 3.0 or re.search(r"\s", value):
            return 0
        return LIKELY if len(value) >= 16 else LOOK
    if HEX.match(value) and len(value) in (32, 40, 56, 64, 96, 128):
        return 0 if prose else LOOK
    if IDENTIFIER.match(value):
        return 0 if prose else LOOK
    if len(value) >= 6 and (kinds >= 3 or (kinds == 2 and (digit or len(value) >= 10))):
        return LIKELY if not prose or kinds >= 3 else LOOK
    return LOOK if not prose and len(value) >= 6 else 0


# ---- rules with a fixed format ----------------------------------------------------------------------------
def base62_crc(text, digits):
    number, alphabet = zlib.crc32(text.encode()) & 0xFFFFFFFF, "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
    out = ""
    while number:
        number, rest = divmod(number, 62)
        out = alphabet[rest] + out
    return out.rjust(digits, "0")

def is_github(match):
    body = match.group(0)[4:]
    return CERTAIN if base62_crc(body[:-6], 6) == body[-6:] else LOOK

def is_jwt(match):
    try:
        head, body = (json.loads(base64.urlsafe_b64decode(p + "=" * (-len(p) % 4)).decode("utf-8")) for p in match.group(0).split(".")[:2])
    except (ValueError, UnicodeDecodeError, binascii.Error):
        return 0
    if "alg" not in head or not isinstance(body, dict) or body.get("sub") == "1234567890":
        return 0
    expires = body.get("exp")
    return LOOK if isinstance(expires, (int, float)) and expires < time.time() else LIKELY

def is_random(match):
    value = match.group(match.lastindex or 0)
    return LIKELY if entropy(value) >= 3.0 and not HOLDER.match(value) else 0

FORMATS = [  # name, words that must be in the lower-case text, pattern, extra test
    ("AWS key", ["akia", "asia"], r"\b(?:AKIA|ASIA)[A-Z2-7]{16}\b", is_random),
    ("AWS secret key", ["secret"], r"(?i:secret_?access_?key|aws_secret(?:_key)?)[\"']?\s{0,5}[=:]\s{0,5}[\"']?([A-Za-z0-9/+]{40})(?![A-Za-z0-9/+=])", is_random),
    ("GitHub token", ["ghp_", "gho_", "ghu_", "ghs_", "ghr_"], r"\bgh[pousr]_[A-Za-z0-9]{36}\b", is_github),
    ("GitHub token", ["github_pat_"], r"\bgithub_pat_[A-Za-z0-9]{22}_[A-Za-z0-9]{59}\b", is_random),
    ("GitLab token", ["glpat-", "glrt-", "gldt-", "glptt-", "glcbt-"], r"\bgl(?:pat|rt|dt|ptt|cbt)-[\w\-]{20,64}", is_random),
    ("Slack token", ["xox", "xapp-"], r"\b(?:xox[abeoprs]|xapp)-[A-Za-z0-9\-]{20,200}", is_random),
    ("Slack webhook", ["hooks.slack.com"], r"hooks\.slack\.com/(?:services|workflows|triggers)/([A-Za-z0-9+/]{40,60})", is_random),
    ("Google key", ["aiza"], r"\bAIza[\w\-]{35}(?![\w\-])", is_random),
    ("Azure storage key", ["accountkey="], r"AccountKey=([A-Za-z0-9+/]{86}==)", is_random),
    ("Azure client secret", ["q~"], r"(?<![\w~.\-])[\w~.\-]{3}\dQ~[\w~.\-]{31,34}(?![\w~.\-])", is_random),
    ("Stripe key", ["_live_"], r"\b(?:sk|rk)_live_[A-Za-z0-9]{16,99}\b", is_random),
    ("npm token", ["npm_"], r"\bnpm_[A-Za-z0-9]{36}\b", is_random),
    ("PyPI token", ["pypi-agei"], r"\bpypi-AgEI[\w\-]{50,}", is_random),
    ("Docker Hub token", ["dckr_pat_"], r"\bdckr_pat_[\w\-]{27}", is_random),
    ("Vault token", ["hvs.", "hvb."], r"\bhv[sb]\.[\w\-]{24,200}", is_random),
    ("Databricks token", ["dapi"], r"\bdapi[a-f0-9]{32}(?:-\d)?\b", is_random),
    ("AI service key", ["sk-", "hf_"], r"\b(?:sk-(?:proj|svcacct|admin|ant-api03|ant-admin01|or-v1)-[\w\-]{32,200}|hf_[A-Za-z]{34}\b)", is_random),
    ("SendGrid key", ["sg."], r"\bSG\.[\w\-]{22}\.[\w\-]{43}\b", is_random),
    ("Grafana token", ["glsa_"], r"\bglsa_[A-Za-z0-9]{32}_[0-9a-f]{8}\b", is_random),
    ("Atlassian token", ["atatt3"], r"\bATATT3[\w\-=]{100,250}", is_random),
    ("Terraform token", [".atlasv1."], r"\b[A-Za-z0-9]{14}\.atlasv1\.[\w\-=]{60,70}", is_random),
    ("DigitalOcean token", ["_v1_"], r"\bdo[opr]_v1_[a-f0-9]{64}\b", is_random),
    ("age secret key", ["age-secret-key-1"], r"\bAGE-SECRET-KEY-1[0-9A-Z]{58}\b", is_random),
    ("K3s join token", ["::server:"], r"\bK10[0-9a-f]{64}::server:[0-9a-zA-Z]{16,64}\b", is_random),
    ("signed web token", ["eyj"], r"\beyJ[\w\-]{10,2000}\.eyJ[\w\-]{10,4000}\.[\w\-]{20,1000}", is_jwt),
    ("Discord webhook", ["/api/webhooks/"], r"discord(?:app)?\.com/api/(?:v\d+/)?webhooks/\d{15,22}/([\w\-]{50,90})", is_random),
    ("Teams webhook", ["webhook.office.com", "logic.azure.com"], r"(?:webhook\.office\.com/webhookb2/[\w\-@]{30,90}/IncomingWebhook/|logic\.azure\.com[^\s\"']{20,200}sig=)([\w\-%/]{20,90})", is_random),
    ("Google Chat webhook", ["chat.googleapis.com"], r"chat\.googleapis\.com/v1/spaces/[^\s\"']{5,60}/messages\?key=[\w\-]+&token=([\w\-%]{20,80})", is_random),
    ("Telegram bot token", [":aa"], r"(?<!\d)\d{8,10}:(AA[\w\-]{33})(?![\w\-])", is_random),
    ("Twilio key", ["sk"], r"\bSK[0-9a-f]{32}\b", is_random),
    ("Mailgun key", ["key-"], r"\bkey-[0-9a-f]{32}\b", is_random),
    ("Shopify token", ["shp"], r"\bshp(?:at|ca|pa|ss)_[a-fA-F0-9]{32}\b", is_random),
    ("Linear key", ["lin_api_"], r"\blin_api_[A-Za-z0-9]{40}\b", is_random),
    ("Notion token", ["ntn_", "secret_"], r"\b(?:ntn_[A-Za-z0-9]{40,50}|secret_[A-Za-z0-9]{43})\b", is_random),
    ("Figma token", ["figd_"], r"\bfigd_[\w\-]{40,}", is_random),
    ("New Relic key", ["nrak-"], r"\bNRAK-[A-Z0-9]{27}\b", is_random),
    ("Sonar token", ["sqp_", "squ_", "sqa_"], r"\bsq[pua]_[0-9a-f]{40}\b", is_random),
    ("Artifactory key", ["akcp"], r"\bAKCp[A-Za-z0-9]{60,80}\b", is_random),
    ("Sentry token", ["sntr"], r"\bsntr[yu]s?_[\w\-+/=]{40,200}", is_random),
    ("Airtable token", ["pat"], r"\bpat[A-Za-z0-9]{14}\.[0-9a-f]{64}\b", is_random),
    ("Tailscale key", ["tskey-"], r"\btskey-[a-z]+-[\w\-]{20,80}", is_random),
    ("WireGuard key", ["privatekey"], r"(?i)\bPrivateKey\s*=\s*([A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=)", is_random),
    ("second factor", ["otpauth://"], r"otpauth://[ht]otp/[^\s\"']{0,200}[?&]secret=([A-Za-z2-7]{16,80})", is_random),
    ("link with a signature", ["sig="], r"[?&]sig=([A-Za-z0-9%/+]{43,70}={0,2})", is_random),
]
HOOK = re.compile(r"https://[\w.\-]{4,80}/(?:services|hooks|api/webhooks|webhook\w*|incoming\w*|workflows)/((?:[\w\-@]{6,120}/){0,4}[\w\-]{16,200})")
NAMED_KEY = re.compile(r"(?m)^\s*(?:export\s+)?[A-Z0-9_]{0,40}(?:APP_KEY|HMAC|AUTH|SIGNING_KEY|SALT|PEPPER)(?:_KEY)?\s*=\s*[\"']?(?:base64:)?([^\s\"'$]{8,200})[\"']?\s*$")
SHELL_VALUE = r"(?m)^\s*(?:export\s+|local\s+|set\s+)?%s=[\"']?([^\s\"'$`(]{4,64})[\"']?\s*(?:#.*)?$"
SHELL_LOGIN = re.compile(r"(?:-u|--user|--auth|--creds)[ =]?[\"']?\$\{?\w{1,30}\}?:\$\{?(\w{1,30})\}?|(?:-p|--pass(?:word)?|-w|-a|-pw)[ =]?[\"']?\$\{?(\w{1,30})\}?")
SEED = re.compile(r"(?i)\b(?:totp|otp|2fa|mfa|authenticator|one.time)\b[^\n]{0,40}?[\s:=\"']((?:[A-Z2-7]{16}|[A-Z2-7]{26}|[A-Z2-7]{32}|(?:[A-Za-z2-7]{4} ){3,7}[A-Za-z2-7]{4}))(?![A-Za-z0-9])")
SECRETS_FILE = re.compile(r"(?i)(?:^|/)[\w.\-]*(?:secrets?|smbcredentials|htpasswd)$")


FORMATS = [(n, t, re.compile(p), f) for n, t, p, f in FORMATS]
IN_CODE = re.compile(r"""(?i)\b(?:pwd|passw(?:or)?d|passwort|kennwort|secret)\w*\s*(?:===?|!==?)\s*["']([^"'\n]{6,64})["']|\bPlainAuth\([^,\n]{0,60},[^,\n]{0,80},\s*"([^"\n]{6,64})\"""")
KEY_HEAD = re.compile(r"-----BEGIN ((?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY|PGP PRIVATE KEY BLOCK|OpenVPN Static key V1)-----")
COMMANDS = [  # programs that take a password on the command line: word that must be present, pattern
    ("sshpass", r"\bsshpass\s+-p\s*(\S+)"), ("mysql", r"\bmysql(?:dump|admin)?\b[^\n|;]{0,120}?\s(?:-p|--password=)([^\s\-]\S*)"),
    ("curl", r"\bcurl\b[^\n|;]{0,200}?\s(?:-u|--user)[ =]?[\"']?[\w.@\\\-]+:([^\s\"']+)"), ("smbclient", r"\bsmbclient\b[^\n]{0,120}?-U\s*[\"']?[\w.\\/\-]+%([^\s\"']+)"),
    ("ldap", r"\bldap(?:search|modify|add|whoami|passwd)\b[^\n|;]{0,200}?\s-w\s*([^\s]+)"), ("ipmitool", r"\bipmitool\b[^\n|;]{0,120}?\s-P\s*(\S+)"), ("plink", r"\bplink\b[^\n]{0,80}?\s-pw\s+(\S+)"),
    ("freerdp", r"(?i)\bxfreerdp\d?\b[^\n]{0,160}?\s/p:(\S+)"), ("rdesktop", r"\brdesktop\b[^\n]{0,120}?\s-p\s+(\S+)"), ("net use", r"(?i)\bnet\s+use\b[^\n]{0,120}?/user:\S+\s+(\S+)"),
    ("docker login", r"\bdocker\s+login\b[^\n|;]{0,120}?\s(?:-p|--password)[ =](\S+)"), ("snmp", r"\bsnmp(?:get|walk|bulkwalk)\b[^\n|;]{0,120}?\s-[AX]\s*[\"']?([^\s\"']+)"),
    ("openssl", r"\bopenssl\b[^\n]{0,160}?\spass:(\S+)"), ("sqlplus", r"\bsqlplus\s+[\w\-]+/([^\s@\"']+)@"), ("htpasswd", r"\bhtpasswd\b[^\n]{0,20}?-\w*b\w*\s+\S+\s+\S+\s+(\S+)"),
    ("echo", r"\becho\s+[\"']?([^\s\"'|]+)[\"']?\s*\|\s*(?:sudo\s+-S|kinit|passwd\s+--stdin|docker\s+login)"), ("password password", r"(?m)^\s*(?:d-i\s+)?\S*passw\S*\s+password\s+(\S+)\s*$"), ("send", r"\bsend\s+(?:--\s+)?[\"']([^\"'\\]{5,40})\\[rn][\"']"),
    ("set", r"(?im)^\s*set\s+\w*(?:pass(?:word|wd)?|pwd|pw)\s+[\"{]?([^\s\"{}\[$=]+)"), ("identified by", r"(?i)\bIDENTIFIED\s+BY\s+[\"']([^\"']+)[\"']"),
    ("securestring", r"(?i)ConvertTo-SecureString\s+(?:-String\s+)?[\"']([^\"']+)[\"']"), ("machine", r"\bmachine\s+\S+\s+login\s+\S+\s+password\s+(\S+)"),
    ("password '", r"\bPASSWORD\s+'([^'\n]{4,64})'"), ("sendline", r"\bsendline\s*\(\s*[bfr]?[\"']([^\"'\n]{4,64})[\"']"), ("redis-cli", r"\bredis-cli\b[^\n|;]{0,120}?\s-a\s+[\"']?([^\s\"']+)"),
    ("sendln", r"\bsendln\s+[\"']([^\"'\n]{4,64})[\"']"), ("community", r"(?im)\bcommunity\s+[\"']?(?!public\b|private\b)([^\s\"';]{4,64})[\"']?\s+(?:authorization|ro\b|rw\b|view|\{)"),
    ("tacplus", r"(?im)\btacplus-server\b[^\n]{0,80}?\b(?:secret|key)\s+[\"']([^\"'\s]{4,64})[\"']"), ("radius", r"(?im)\bradius-server\b[^\n]{0,80}?\b(?:secret|key)\s+[\"']([^\"'\s]{4,64})[\"']"),
    ("identify", r"(?im)\bNickServ\b:?\s+IDENTIFY\s+(?:\S+\s+)?(\S{4,64})[ \t]*$"), ("jdbc:oracle", r"(?i)jdbc:oracle:\w+:[\w$]{2,30}/([^\s/\"'@]{4,64})@"),
    ("<<<", r"\b(?:kinit|sudo|su|\w*passwd|cryptsetup|smbclient|gpg|openssl|mysql|mount)\b[^\n|;]{0,80}?<<<\s*[\"']?([^\s\"'$]{4,64})"), ("unprotect", r"(?i)\.(?:un)?protect\s*\(?\s*(?:password\s*:=\s*)?[\"']([^\"'\n]{4,64})[\"']"),
    ("connect", r"\b\w*connect\w*\s*\(\s*[\w&.*>\-]+\s*,\s*\"[^\"\n]{0,80}\"\s*,\s*\"[^\"\n]{1,60}\"\s*,\s*\"([^\"\n]{4,64})\""),
    ("auth", r"(?i)\b(?:auth\s*=\s*\(|\w*basicauth\()\s*[\"'][\w.@\\\-]{1,40}[\"']\s*,\s*[\"']([^\"'\n]{4,64})[\"']\s*\)"),
    ("aws_secret_access_key", r"aws_secret_access_key\s+([A-Za-z0-9/+]{40})(?![A-Za-z0-9/+=])"),
    ("net user", r"(?i)\bnet\s+user\s+[\w.\-]+\s+(?!/)([^\s/]\S{3,63})"), ("open ", r"(?ms)\Aopen \S+\s+^user \S+ (\S{4,64})\s*$"),
    ("community ", r"(?m)^\s*r[wo]community6?\s+(?!public\b|private\b)([^\s\"']{4,64})"), ("requirepass", r"(?m)^\s*(?:requirepass|masterauth)\s+[\"']?([^\s\"']{4,128})[\"']?\s*$"),
    ("@tcp(", r"[\"'`=\s][\w.\-]{1,40}:([^\s\"'`@]{4,64})@(?:tcp|unix)\("), ("sqlplus", r"\bsqlplus\s+(?:-\w+\s+){0,3}[\w$\-]+/[\"']?([^\s@\"']{4,64})[\"']?@"),
    ("getbytes", r"(?i)getbytes\(\s*[\"'][\w.\\@\-]{1,40}:([^\s\"']{4,64})[\"']\s*\)"), ("password_hash", r"\{\{\s*[\"']([^\"'\n]{4,64})[\"']\s*\|\s*password_hash\b"),
    ("input password", r"(?im)^\s+input password\s+\S+(?:\t|\s{2,})([^\s$]\S{3,63})\s*$"), (".connect(", r"\.connect\(\s*[\w.\"'\[\]]{1,60}\s*,\s*\d{1,5}\s*,\s*[\"'][\w.@\\\-]{1,40}[\"']\s*,\s*[\"']([^\"'\n]{4,64})[\"']"),
    ("radius-server", r"(?im)^\s*(?:radius|tacacs)-server\b[^\n\"']{0,80}?\bkey\s+(?:0\s+)?(?![5-9]\s)([^\s\"']{4,64})\s*$"), ("enable", r"(?im)^\s*enable\s(?:password|secret)(?:\s+[0-9])?\s+(\S+)\s*$"), ("username", r"(?im)^\s*username\s+\S+[^\n]{0,40}?\s(?:password|secret)(?:\s+[0-9])?\s+(\S+)\s*$"),
]
COMMANDS = [(word, re.compile(pattern)) for word, pattern in COMMANDS]
URL_LOGIN = re.compile(r"\b[a-zA-Z][\w+.\-]{1,24}://([^\s:/?#@\"'<>]{0,64}):([^\s/?#\"'<>]{1,128})@([\w.\-\[\]]+)")
BASIC = re.compile(r"(?i)\bauthorization[\"']?\s{0,3}[:=]\s{0,3}[\"']?(basic|bearer|token)\s+([A-Za-z0-9+/=_\-.]{8,1000})")
SHADOW = re.compile(r"(?m)^[\w.\-@]{1,64}:(?:\$(?:1|2[abxy]?|5|6|7|y|gy|apr1)\$|\{S?SHA\d*\})[^:\s]{8,}(?::|$)")
OWNERS = r"(?:db|my|user|root|admin|sql|ftp|ssh|smtp|mail|ldap|bind|sudo|vnc|login|key|store|wifi|wlan|sys|app|svc|host|proxy|remote)"
SHORT_OWNER = re.compile(OWNERS + r"\Z")
LABEL = r"""pass(?:word|wort|wd|phrase|code)(?!ed)|(?<![a-z])(?:pswd|pword|psswd|paswd|psw|userpw)(?![a-z])|(?<![a-z])pass(?![a-z])|pwd|(?<![a-z0-9])pw(?![a-z])|kennwort|mot\ de\ passe|(?<![a-z])mdp(?![a-z])|contrase(?:ñ|n)a|(?<![a-z])senha|
    wachtwoord|hasło|пароль|密码|密碼|パスワード|पासवर्ड|(?P<token>secret|token|api[-_ ]?key|access[-_ ]?key|auth[-_]?key|private[-_]?key|credential|encryption[-_]?key)"""
LABEL += r"|(?<![a-z])" + r"(?:auth_?tok(?:en)?|key[ _]?material|(?<=pre-shared[ ])key|(?<=preshared[ ])key)(?![a-z])|(?<![a-z])" + OWNERS + r"(?:pass|pwd?)(?![a-z])"
TAIL_NO = re.compile(r"""(?ix)^[_\-\ ]?(?:files?|paths?|dir|folder|url|uri|endpoint|name|type|len|length|size|min|max|count|policy|encryption|scheme|storage|backend|plugin|method|expir\w*|ttl|age|hash\w*|digest|algo\w*|cipher|prompt|field|label|hint|reset|
    change\w*|valid\w*|check|regex|pattern|mask|required|enabled|disabled|auth\w*|id|index|ref|refs|column|limit|header|class|store|manager|provider|source|format|strength|rule|less|protected|text|s?:?\s*\d+$|
    izer|ize|ized|key_?ref|input|box|again|confirm\w*|mismatch|error|incorrect|wrong|failed|encrypted|rotation|scope|version|usage|budget|per_|s_)""")
HEAD_NO = re.compile(r"(?i)(?<![a-z])(?:no|has|is|needs?|check|show|forgot(?:ten)?|reset|change|max|min|prompt|without|use|verify|validate|hash(?:ed)?|encrypt(?:ed)?|bad|invalid|wrong|lost|with|by|public|next|prev|csrf|xsrf|cancellation|cancel)[_\- ]?\Z")
AFTER = re.compile(r"""(?x)(?P<tail>[A-Za-z0-9_\-]{0,30})(?P<close>(?:["'\]\)}*`]|</?\w{1,12}>){0,4})[ \t]{0,30}(?P<sep>\?=|:=|：|＝|=>|==|->|→|[:=|>]|\t|,[ \t]*(?=["'])|is\b|ist\b|lautet\b|est\b|es\b|[–\-](?=[ ]))[ \t*]{0,30}(?:</?\w{1,12}>){0,2}
    (?:[bBrRuUnN]?(?P<q>["'`“„«])(?P<quoted>[^"'`”“»\n]{0,300})|(?P<bare>[^\s"'`<>]{1,300}|<[^\n]{0,40}))""")
WINDOWS_HASH = re.compile(r"(?m)^[^\s:]{1,64}:\d{3,10}:[0-9a-fA-F]{32}:[0-9a-fA-F]{32}:")
DISGUISED = [  # everybody can turn these back into the password, because the way is public
    ("group policy", ["cpassword"], r"(?i)\bcpassword=\"([A-Za-z0-9+/]{16,400}={0,2})\""), ("Cisco type 7", [" 7 "], r"(?im)^[^\n!]{0,120}\b(?:password|secret|key|key-string|key-chain)\s+7\s+([0-9A-F]{6,120})\s*$"),
    ("Juniper", ["$9$"], r"(\$9\$[A-Za-z0-9./\-]{6,120})"), ("remote desktop", ["password 51:b:"], r"(?i)password 51:b:([0-9A-F]{40,})"), ("WinSCP", ["password=a35c"], r"(?im)^Password=(A35C[0-9A-F]{8,})\s*$"),
    ("mRemoteNG", ["<node", "password="], r"(?i)<Node\b[^>\n]{0,2000}\bPassword=\"([A-Za-z0-9+/]{24,400}={0,2})\""), ("Remmina", ["[remmina]"], r"(?m)^password=([A-Za-z0-9+/]{8,400}={0,2})$"),
    ("VNC", ["passw"], r"(?im)^\s*(?:\"?password\"?|passwd)\s*=\s*(?:hex:)?([0-9a-f]{16}|[0-9a-f]{2}(?:,[0-9a-f]{2}){7})\s*$"), ("browser", ["encryptedpassword"], r"\"encryptedPassword\"\s*:\s*\"([A-Za-z0-9+/]{20,400}={0,2})\""),
]
DISGUISED = [(name, triggers, re.compile(pattern)) for name, triggers, pattern in DISGUISED]
CODES = re.compile(r"(?i)(?:recovery|backup|back-up|emergency|scratch|wiederherstellungs|secours)[ \-]?(?:codes?|keys?)\b")
ONE_CODE = re.compile(r"(?m)^[ \t\-*•\d.)]{0,6}([a-zA-Z0-9]{4,8}[\- ][a-zA-Z0-9]{4,8}(?:[\- ][a-zA-Z0-9]{4,8}){0,3}|\d{8}|[a-z0-9]{10,16})[ \t]*$")
DRIVE_KEY = re.compile(r"(?<![\d\-])\d{6}(?:-\d{6}){7}(?![\d\-])")
PIN = re.compile(r"(?i)\b(door|gate|alarm|safe|keypad|entry|sim|card|phone|tablet|locker|cabinet|rack|voicemail|badge|\w{0,12}card|chipkarte|tür|tresor|alarmanlage|porte|puerta|coffre)\b[^\n]{0,40}?\b(?:pin|puk|code|combination|kombination|código)\b[^\n\d]{0,20}(?<!\d)(\d{4,8})(?!\d)|(?m:\b(?:door|gate|alarm|safe|locker|tür|tresor|porte|puerta)\b[^\n:=]{0,30}[:=]\s*(?=[*#]?\d+[*#]?\s*$)[*#]?(\d{4,8}))|\b(?:pin|puk)\b\s*(?:code)?\s*(?:is|ist|=|:)\s*(\d{4,8})(?!\d)")
IS = r"\bis\b(?: now| still)?|\bist jetzt\b|\bes ahora\b|\best maintenant\b|\bwas\b|\bhai\b|\bhain\b|\b(?:set|changed|reset|updated) to\b|\bist\b|\blautet\b|\best\b|\bes\b|\bé\b|\bè\b|\bär\b|\ber\b|\bje\b|\bjest\b|\blà\b|\badalah\b|है|हैं|是|为|は|هي|هو|[:=→：＝]|->"
PROSE = re.compile(r"(?i)[^\n:=：]{0,60}?(?:" + IS + r")\s{0,5}[\"'“„«「]?([^\s\"'”“»<>」]{4,64})")
PLAIN = re.compile(r"[ \t]{1,4}[\"'“„«]?([^\s\"'”“»<>]{6,64})[\"'”»]?[ \t]*(?:$|\n|\)|(?:for|on|at) (?:the |a )?\w|(?:valid|till|until|expires|gültig|bis|valable)\b)")
LOCKFILE = re.compile(r"(?i)(?:^|/)(?:[\w.\-]*[\-.]lock(?:\.\w+)?|[\w\-]+-lock\.\w+|lockfile|go\.sum|npm-shrinkwrap\.json|sha\d*sums?|checksums?)(?:\.\w+)?$")
PAIR = re.compile(r"(?m)^[ \t\-*•>]{0,6}(?:[\w .\-]{2,40}[:=]\s+|(?:[\w.\-]{2,30}[ \t]+){1,3})?([\w.@\\\-]{2,40})\s*(?:/|\||:|,|;|\t| {2,}| - )\s*(\S{6,40})[ \t]*$")
NO_VALUE = re.compile(r"/.*/|^[\w.+\-]{2,}@[\w\-]+(?:\.[\w\-]+)+$|^\d[\d.:,/\-]*$|^[vV]?\d+[.:]|[(\[{<]|(?:(?<=[a-z\-_]{3})|^[a-z0-9_\-.]+)\.(?!\w{4}$)\w{1,4}$|^[0-9a-fA-F:.\-]+$")
NOT_PAIR = re.compile(r"/.*/|[;,|].*[;,|]|^[\w.+\-]{2,}@[\w\-]+(?:\.[\w\-]+)+$|^\d[\d.:,/\-]*$|^[vV]?\d+[.:]|@v?\d|[(\[{<]|(?:(?<=[a-z\-_]{3})|^[a-z0-9_\-.]+)\.(?!\d{4}$)\w{1,4}$|^[0-9a-fA-F:.\-]+$")
JOINED = re.compile(r"(?i)(?:server|data source|host|user id|uid|username|user|database)\s*=[^;\n]{1,120};?[^;\n]{0,60};?\s*\Z")
SETTING = re.compile(r"(?i)(?:user|login|account|host|server|uid|benutzer|konto|gebruiker|utilisateur|usuario|usuário|utente|inlog|ssid|device|ユーザー?|アカウント|用户|账号|пользователь|użytkownik|identifiant|compte)[\w \-]{0,12}[\"']?\s{0,3}(?:[:=>|\t：＝]|$)|(?m:^\s*(?:user|login|host|server|benutzer|gebruiker|inlog|utente|usuario)\s+\S+\s*$)")
NEAR = re.compile(r"(?i)user|login|\b(?:account|benutzer\w*|konto|utilisateur|identifiant|usuario|usuário|utente|gebruiker|uid|host\w*|server|zugang|root|admin\w*|vpn|wifi|wlan|ssid|log in|sign in|url|portal|router|switch)\b|\b\d{1,3}(?:\.\d{1,3}){3}\b|ユーザ|用户|пользователь")
ADMIN = re.compile(r"(?i)^(?:root|admin(?:istrator)?|sa|sys|system|oracle|postgres|ubuntu|ec2-user|pi|guest|operator|service|svc[_\-]\w+)$")
LOGIN_NEAR = re.compile(r"(?i)\b(?:user(?:name|id)?|login|account|benutzer(?:name)?|konto|utilisateur|identifiant|usuario|uid|host|server|zugang)\b")
# passwords in commands and calls: by the shape of the option, not by a list of programs
USER_OPT = r"(?:-u|-U|-user|--user(?:name)?|/u:?|/ru|/user:|-l)"
SHAPES = [(re.compile(r"(?m)^\s*(?:setenv|ENV|export|declare -x)\s+\w*(?:PASS(?:WORD|WD)?|PWD|PW|passw(?:or)?d|SECRET)\w{0,3}\s+[\"']?([^\s\"'$]{4,64})[\"']?\s*$"), 1),
          (re.compile(r"(?m)^[^\n#]{0,300}?" + USER_OPT + r"[ =:]?\s?[\"']?[\w.\\@\-]{2,64}[\"']?[^\n]{0,80}?\s(?:-p|-P|-pw|-pass(?:word)?|--pass(?:word|wd)?|--http-password|/p:?|/rp|/pass(?:word)?:)[ =:]?\s?([\"']?)([^\s\"']{4,64})\1(?=\s|$)"), 2),
          (re.compile(r"\becho\s+[\"']?([^\s\"'|$]{4,64})[\"']?\s*\|\s*(?:sudo|kinit|passwd|chpasswd|docker|[\w\-]+\s+login|cryptsetup|openssl)\b"), 1),
          (re.compile(r"(?i)conn(?:ect(?:ion)?)?(?![a-z])[^\n]{0,24}?[\"'(\s=]([\w$]{2,30})/([^\s/\"']{4,64})@[\w.\-]{3,}"), 2),
          (re.compile(r"\b(?:database|connect|getConnection|mysqli?_connect|mysqli|dbConnect|login|authenticate|Credentials?|PlainAuth)\s*\((?:\s*[\"'][^\"'\n]{0,120}[\"']\s*,){1,3}\s*[\"']([^\"'\n]{4,64})[\"']\s*[,)]"), 1),
          (re.compile(r"(?i)\bcreateUser\s+\S+\s+(?:-e\s+\S+\s+)?(?:MD5|SHA[\d\-]*)\s+[\"']?([^\s\"']{4,64})"), 1),
          (re.compile(r"(?m)^[^\n#]{0,300}?\s(?:-u|-a|-U|--user|--auth|--creds?)[ =]?[\"']?([a-zA-Z][\w.\\@\-]{1,40})[:,%]([^\s\"',]{4,64})[\"']?(?=\s|$)"), 2),
          (re.compile(r"(?i)\s-User(?:name)?\s+[\"']?[\w.\\@\-]{2,64}[\"']?\s[^\n]{0,80}?-Pass(?:word)?\s+([\"']?)([^\s\"'$(]{4,64})\1(?=\s|$)"), 2),
          (re.compile(r"(?m)^\s*rootpw\s+(?:--plaintext\s+)?(?!--)([^\s\"'$]{4,64})\s*$"), 1)]
LOGIN_LINES = re.compile(r"(?m)^[ \t\-|]{0,12}([a-z_][\w.\-]{1,31}):(\S{4,64})[ \t]*$")
LOG_IN_WITH = re.compile(r"(?i)\b(?:log ?-?in|log ?-?on|sign ?-?in|anmelden|einloggen|anmeldung|connect|connexion|connectez|se connecter|login|melde dich|inloggen|accede|acceder|entrar|accedi)\b[^\n]{0,40}?\b(?:with|mit|as|using|avec|met|con|com|als|en tant que)\s+[\"'„“]?([\w.@\\\-]{2,40})[\"'”“]?(?:\s*/\s*|\s*,\s*|\s+(?:and|und|et|en|y|e|&|/)\s+)[\"'„“]?([^\s\"'”“<>]{5,64})")
KEY_FOR = re.compile(r"(?i)\b(?:key|clé|schlüssel|clave|chiave|sleutel)\s+(?:for|pour|für|voor|de|per)\s+[^\n]{2,60}?\s(?:is|est|ist|es|è)\s+[\"'„“]?([^\s\"'”“]{6,64})")
KEY_BELOW = re.compile(r"(?im)\b(?:network|ssid|netz\w*|wlan|wi-?fi|réseau|red)\b[^\n:=]{0,20}[:=][^\n]{2,60}\n[^\n:=]{0,20}\b(?:key|schlüssel|clé|clave|code|chiave)\s*[:=]\s*(\S{8,63})[ \t]*$")
WIFI_KEY = re.compile(r"(?i)(?:\bwi-?fi|\bwlan|\bwpa\d?|\bssid|réseau)\b[^\n]{0,60}?\b(?:key|clé|schlüssel|clave|chiave|sleutel|code|暗号化キー|キー|密钥)\b\s*(?:is|ist|est|es|[:=：])?\s*[\"'„“]?([^\s\"'”“]{8,63})")
BASE64_WORD = re.compile(r"\becho\s+(?:-n\s+)?[\"']?([A-Za-z0-9+/]{6,200}={0,2})[\"']?\s*\|\s*(?:base64\s+(?:-d|-D|--decode)|openssl\s+(?:enc\s+)?-?base64\s+-d)")
ASKED = re.compile(r"(?i)pass ?wor[dt]|passwd|\bpwd\b|\bpw\b|kennwort|mot de passe|\bmdp\b|contraseña|wachtwoord|hasło|\bcreds?\b|credentials|zugangsdaten|\b(?:send|give|need|tell|schick|gib|brauche)\b[^\n]{0,30}\b(?:login|access|zugang)\b|\blogin\b[^\n]{0,40}(?:\?|\bagain\b|\bnochmal\b)|パスワード|密码|senha")
TEMPLATE = re.compile(r"(?i)[\[<{(](?:first |last |full |employee )?(?:name|date|datum|vorname|nachname|nom|nombre|signature|position)[\]>})]|\b(?:template|vorlage|muster|modèle|plantilla)\b[^\n]{0,40}$|^\W*(?:template|vorlage|muster)\b")
BLANK = re.compile(r"(?m)^[^\n]{0,80}(?:_{4,}|\.{6,}|\[ ?\][^\n]*\[ ?\])[^\n]{0,80}$")
WHO = r"(?:root|(?:db|sys|web|net|local)?admin(?:istrator)?|service|operator|postgres|oracle|sa|svc[_\-]\w+|[a-z]+_(?:rw|ro|admin|user|svc))"
SAID = [re.compile(p) for p in (  # the first two say it so clearly that a weak password counts too
    r"(?i)\b" + WHO + r"\b[^\n]{0,60}?\b(?:is still|is now|still|is|ist(?: noch| jetzt)?|sigue siendo|est(?: toujours)?|then(?: type)?|dann|y luego|luego|puis|and then)\s+(\S{6,64})",
    r"(?i)\b(?:set|reset|changed|put|gesetzt|gestellt)\s+(?:the\s+)?(?:[a-z][\w.\-]{1,31}|it|user \w+)\s+(?:to|back to|auf)\s+(\S{6,64})",
    r"(?i)\b(?:code ?word|losung|kennung|codewort|palabra clave|(?:if|when) (?:it|he|she|they) asks?,? (?:say|type|enter|use)|new one is|neue ist|old one was|nueva es)\b\s*(?:is|ist|es|:)?\s*[\"'`„“]?(\S{6,64})",
    r"(?i)\b(?:log ?(?:ged)?-?(?:in|on)|sign in|get in|anmeld\w*|einloggen|entrar|acceder|connexion|connecter|inloggen|accedere)\b[^\n]{0,80}?(?:,|:|\bthen\b(?: type)?|\bluego\b|\bpuis\b|\bdann\b|/|\()\s*[\"'`„“]?([^\s,]{6,64})",
    r"(?i)\b" + WHO + r"\b[^\n]{0,60}?(?:->|=>|→)\s*(\S{6,64})",
    r"(?i)(?:^|\s)(\S{8,64})\s*(?:<-+|<=+|←)\s*[\w.\-]+",
    r"(?i)\b(?:wi-?fi|wlan|ssid|guest net(?:work)?|gäste-?netz)\b[^\n]{0,50}?(?:\bits|\bit's|\bis|\bist|:|,|\b(?:labor|lab|büro|office|gäste|guest))\s+(\S{8,63})",
    r"(?i)\b(?:pin|puk|code)\s+(?:for|für|pour|para|of|to)\s+[^\n:]{3,60}:\s*(\S{4,20})",
    r"(?i)(?:^|[\s(])(?:\d{1,3}(?:\.\d{1,3}){3}|[a-z][\w\-]*(?:\.[\w\-]+){1,5}|" + WHO + r")(?:\s+-\s+|\s*,\s+|\s+/\s+)[a-z][\w.\-]{1,31}(?:\s+-\s+|\s*,\s+|\s+/\s+)(\S{8,64})",
    r"(?i)(?:^|[\s:(])" + WHO + r"\s*,\s+(\S{8,64})",
)]
LOG_LINE = re.compile(r"(?i)^\W?\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d|^[A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d|\b(?:publickey|sshd|DEBUG|INFO|WARN|ERROR)\b|\b(?:commit|merge|branch|version|build|release)\b[^\n]{0,20}$")
STRONG_WORD = re.compile(r"(?:^|[\s\"'„“(])([^\s\"'”“<>()]{8,24})(?=[\s\"'”“).,;]|$)")
TALKS_OF_LOGIN = re.compile(r"(?i)\blog(?:ged)? ?(?:in|on)\b|\bpass ?wor[dt]\b|\bpwd?\b|kennwort|zugangsdaten|anmeld|\bcredentials?\b|mot de passe|\bmdp\b|contraseña|account locked|have reset|\bpasscode\b|パスワード|ログイン")
SPEAKER = re.compile(r"(?:^|[\]\-,>\d] ?)<?[^\W\d_][\w .'\-]{1,40}(?:>|: )")
SPOKEN_TO = re.compile(r"^(?:sudo\b|su\b|ssh\b|passwd\b|kinit\b|mysql\b.*-p|ldapsearch\b.*-W|scp\b|psql\b)")
AT_HOST = re.compile(r"(?m)(?:^|\s)(?:[\w.\-]{2,32}@[\w.\-]{2,60}|(?:\d{1,3}\.){3}\d{1,3}(?:\s+[\w.\-]{2,32})?)\s*(?:->|=>|→|\s:\s|\|)\s*(\S{4,64})[ \t]*$")
BEHIND_HOST = re.compile(r"(?im)\b(?:cred(?:ential)?s?|login|access|zugang|accès|acceso)\b[^\n]{0,60}[ \t(]([a-z_][\w.\-]{1,31})\s?[:/]\s?([^\s/:]{4,64})[ \t)]*$")
FIELDS = re.compile(r"(?m)^[ \t\-*•>]{0,6}((?:\d{1,3}\.){3}\d{1,3}|[a-z][\w\-]*\d[\w.\-]*|[\w\-]+(?:\.[\w\-]+){1,5})(?:\s*[:,/|;]\s*|[ \t]{2,8}|\t)([\w.@\\\-]{2,40})(?:\s*[:,/|;]\s*|[ \t]{2,8}|\t)(\S{4,40})[ \t]*$")
SERIAL = re.compile(r"(?i)(?:^|[;,|\t])\W?(?:serial|s/?n|seriennummer|asset|inventar\w*|mac|model)\b[^\n;,|\t]{0,12}(?=[;,|\t\n]|$)")
PASS_OPTION = re.compile(r"\s-(?:p|P|pw|pass)|--(?:http-)?pass|/p:|/rp\b|/p |/pass")
CONFIG = set("yaml yml json jsonl env ini cfg conf cnf properties toml tf tfvars tfstate xml plist config bak old orig ovpn repo netrc sh bash csh tcsh ksh ps1 bat cmd".split())
WORDS_FILE = re.compile(r"(?i)(?:^|/)(?:messages|locale|locales|lang|i18n|l10n|translations?|strings)[\w.\-]*(?:/|$)|(?:^|/)(?:[a-z]{2}|[a-z]{2}[-_][A-Za-z]{2})\.(?:json|ya?ml|properties|po)$|\.(?:po|pot|xlf|resx|strings|arb)$")

# ---- signs of pay, appraisals and account numbers ----------------------------------------------------------------
AMOUNT = re.compile(r"(?<![\d.,])\d[\d,.]{3,14}\s?(?:円|元|원|yen|jpy|cny|sgd|pln|zł|sek|dkk|nok|kr\b)|¥\s?\d[\d,]{3,14}|(?:₹|€|£|\$|(?<![a-z])(?:rs\.?|inr|eur|usd|gbp|chf)(?![a-z]))\s{0,3}\d[\d,.' \u00a0]{2,16}|(?<![\d.,])\d[\d,.'\u00a0]{3,16}\d\s{0,3}(?:€|/-|inr|eur|usd|gbp|chf|per (?:annum|month|year)|p\.?a\.?(?![a-z])|lpa|lakhs?|brutto|bruts?)|\d{1,2}(?:[.,]\d{1,2})?\s?(?:%|percent|prozent|lpa|lakhs?)"
    r"|(?<!\d)\d{3,12}(?:[.,]\d{2})?\s{0,3}(?:€|eur|usd|gbp|chf|inr)\b|(?<![\d.,])\d{1,3}(?:[.,]\d{2,3}){1,4}(?![\d])")
A_NAME = r"(?:[\u3040-\u30ff\u4e00-\u9fff]{1,4}[ \u3000][\u3040-\u30ff\u4e00-\u9fff]{1,4}|[A-ZÀ-Ý](?:[^\W\d_]|['’\-])+,? [A-ZÀ-Ý](?:[^\W\d_]|['’.\-])*(?: [A-ZÀ-Ý](?:[^\W\d_]|['’\-])+)?|[A-ZÀ-Ý]\.(?: ?[A-ZÀ-Ý]\.)? ?[A-ZÀ-Ý](?:[^\W\d_]|['’\-])+)"
PERSON = re.compile(r"(?:(?:被評価者|氏名|姓名|被考核人|员工姓名)[\s:：]{1,4}[^\s:_]{2,}|\b(?:Dear|Sehr geehrte(?:[rs]|/r)?|Liebe(?:[rs]|/r)?|Cher|Chère|Estimad[oa]|Prezad[oa]|Gentile|Beste|Hi|Hello|Hallo|Bonjour)\s+(?:(?:Mr|Ms|Mrs|Dr|Herr|Frau|M|Mme|Sr|Sra)\.?\s+)?[A-ZÀ-Ý][a-zà-ÿ]+)"
                    r"|(?i:\b(?:employee|emp|staff|associate|personnel|reviewee|appraisee|mitarbeiter(?:in)?|personal|salarié|collaborateur|matricule|empleado|name of (?:the )?employee|कर्मचारी)[ \w./()\-]{0,14}\s*[:#|\t]\s*(?!_|\.\.|<|\[|\s*(?:\n|$))[^\s_:|<\[]{2,})"
    r"|\b(?:Dear|Sehr geehrte(?:[rs]|/r)?|Liebe(?:[rs]|/r)?|Chère?|Estimad[oa]|Prezad[oa]|Gentile|Beste|Hi|Hello)\s+(?:[A-ZÀ-Ý]\.\s?)?[A-ZÀ-Ý][\w'’\-]+|(?i:emp(?:loyee)? (?:no|name)\s{0,6}:\s{0,6}[^\s_.<\[]\S{2,})"
                    r"|\b(?:certify that|settlement of|statement (?:of|for)|payslip (?:of|for)|review (?:of|for)|feedback (?:on|for)|regarding|concerning)\s+(?:(?:Mr|Ms|Mrs|Dr)\.?\s+)?" + A_NAME +
                    r"|(?i:\bemployee(?: name)?|mitarbeiter(?:/in|in)?|salarié|medewerker|empleado)[ \t]{2,}" + A_NAME + r"|\b(?:Mr|Ms|Mrs|Herrn?|Frau|Mme|Monsieur|Madame)\.? [A-ZÀ-Ý][\w'’\-]+|\b(?:between|zwischen|entre)\b[^\n]{3,90}?\b(?:and|und|et)\s+(?:(?:Mr|Ms|Mrs|Herrn?|Frau)\.?\s+)?" + A_NAME + r"|[^\W\d_]{2,20}(?: [^\W\d_]{1,20})? ?(?:殿|様)|(?m:^[ \t]*(?i:name|nom|nombre|nome|naam|to|an|for)[ \t]*[:\t][ \t]*)" + A_NAME)
LETTER = re.compile(r"(?:raise|increase|adjust) your [a-z ]{0,20}(?:salary|pay|wage)|昇給|通知書|年俸|anbieten zu können|shall receive a|(?:terms|contents?) (?:are|is) confidential|settlement agreement|between [^\n]{3,80} and |arbeitsvertrag|contrat de travail|is engaged as|pleased to inform|happy to inform|glad to inform|with effect from|w\.e\.f|effective (?:from|date|\d)|strictly confidential|private (?:and|&) confidential|personal (?:and|&) confidential|has been revised|will be revised|"
                    r"freuen uns|mit wirkung (?:vom|zum)|persönlich|vertraulich|plaisir de vous|à compter du|confidentiel|nos complace|a partir del|per annum|cost to company"
    r"|awarded (?:a|an|the)|has been increased|your (?:revised|new|annual|gross|monthly) [a-z ]{0,20}(?:is|will|has|:)|(?:offer|offering) you the position|happy to offer|pleased to offer|this is to (?:certify|confirm)|recognition of your|"
                      r"wir (?:bieten|erhöhen)|nous avons le plaisir|vous propos|tenemos el placer|de brut anuel"
                    r"|will (?:rise|increase|go up|be raised|be increased) (?:to|by)|per year from|you have been granted|have been awarded|vest over|drawing a (?:gross|net)|wird (?:auf|um) [^\n]{0,40}(?:erhöht|angehoben)|"
                    r"votre (?:salaire|rémunération)|su (?:salario|sueldo)|seu salário|la sua retribuzione")
SLIP = re.compile(r"payslip|pay slip|salary slip|net pay|gross (?:pay|earnings)|earnings|deductions|provident fund|professional tax|income tax|house rent|uan\b|tds\b|gehaltsabrechnung|steuerklasse|sozialversicherung|brutto|netto|"
                  r"bulletin de paie|net à payer|cotisations|días trabajados|líquido"
    r"|\bhra\b|\bpf\b|pay advice|basic\b|grundgehalt|lohnsteuer|auszahlung|salaire de base|net à payer|house rent allowance|cost to company|gross salary|component"
                  r"|leave encashment|notice (?:recovery|pay)|full and final|final settlement|gratuity|reimbursement|special allowance|conveyance")
NAME = re.compile(r"^(?:[A-ZÀ-Ý][\w'’\-]+(?:,? [A-ZÀ-Ý][\w.'’\-]*){1,3}|[A-ZÀ-Ý]\. ?[A-ZÀ-Ý][\w'’\-]+)$")
A_DATE = re.compile(r"^\d{4}-\d\d-\d\d|^\d{1,2}[./\-]\d{1,2}[./\-]\d{2,4}$|^\d{1,2}[ .\-][A-Za-zä]{3,9}[ .\-]\d{2,4}$")
OLD = re.compile(r"(?i)^\W*(?:old|current|alt|bisher\w*|aktuell|from|before|ancien|actuel|antes|actual|vecchio|huidig)\b")
NEW = re.compile(r"(?i)^\W*(?:new|proposed|neu|künftig|to|after|nouveau|propos\w+|nuevo|propuesto|nuovo|nieuw)\b")
ILL = re.compile(r"(?i)\b(?:sick\w*|illness|ill|surgery|burn-?out|rehab\w*|reha|hospital\w*|krank\w*|au|kur|operation|op|depress\w*|maternity|pregnan\w*|schwanger\w*|mutterschutz|maladie|arrêt|baja|enfermedad|maternidad|malattia|ziek\w*|medical|therapy|injury|accident)\b")
HOME = re.compile(r"\b(?:born|birth ?\w*|dob|date of birth|geburts\w*|geb\.?|naissance|nacimiento|nascita|(?:home |private )?address|street|stra(?:ß|ss)e|anschrift|adresse|dirección|private phone|home phone|privat\w*|emergency contact|notfallkontakt|spouse|partner|children|kinder|marital status|familienstand|religion|konfession|nationality|blood group)\b")
NOT_A_NAME = set("""The This That These Those There Then Than They Their Your You Our We It Its If In On At As An And But Or For From Not No Yes So Do Did Does Has Have Had Is Are Was Were Will Would Can Could Should May Must Please Dear Hi
Hello Hallo Bonjour Viele Mit Best Kind Regards Thanks Grüße Freundlichen Employee Employees Manager Managers Company Human Resources Department Team Staff Office Policy Section Chapter Article Annex Page Table Figure Monday Tuesday Wednesday
Thursday Friday Saturday Sunday January February March April June July August September October November December Montag Dienstag Mittwoch Donnerstag Freitag Der Die Das Den Dem Ein Eine Er Sie Es Wir Ich Ihr Ihre Wenn Bei Nach Vor Zum Zur Im Am Ist
Le La Les Un Une Des Il Elle Nous Vous El Los Las Una Se Su Al Del Every Each Any All Some Who When What Where Why How After Before During Until While Since Also Only Next Last First Second New Old Line Press Saw Mill Oven Robot Bench Server Test Build
Mitarbeiter Mitarbeiterin Arbeitnehmer Arbeitgeber Beschäftigte Salarié Employeur Empresa Trabajador""".split())
PEOPLE_VERB = r"(?:is|was|has|had|will|did|didn't|gets|got|earns|asked|asks|wants|needs|expects|erwartet|pregnant|sigue|vuelve|went|called|goes|told|said|seems|failed|ist|war|hat|wird|bekommt|verdient|will|möchte|fehlt|geht|est|sera|gagne|está|va|gana|tiene|quiere|a demandé|weak|struggles)"


NOUN = re.compile(r"(?i)(?:ung|heit|keit|schaft|tion|sion|ment|zeit|geld|lohn|gehalt|plan|stelle|stellen|haus|tag|jahr|monat|woche|budget|bonus|prämie|liste|gruppe|leiter|firma|team|kunde|kunden|projekt|system|server|salary|pay|review|round|band|raises?|increases?|rate|market|offer|salaire|prime|sueldo|salario|empresa)$")
GERMAN = re.compile(r"\b(?:der|die|das|und|wird|werden|ist|sind|nicht|für|mit|von|im|zum|zur|auf)\b")


def A_PERSON(part, line):
    """Does the sentence name somebody? A first and a last name, a name with a verb behind it, or a name before a dash or colon."""
    if any(not set(re.split(r"[ ,]+", m)) & NOT_A_NAME for m in re.findall(A_NAME, part)) or re.search(r"\b(?:Mr|Ms|Mrs|Herrn?|Frau|Mme|M\.|Sr\.|Sra\.) [A-ZÀ-Ý]", part):
        return True
    for m in re.finditer(r"(?:^|[^\w])([A-ZÀ-Ý][a-zà-ÿ'’\-]{2,20})(?:'s\b|’s\b|\s+" + PEOPLE_VERB + r"\b|\s*[-–:]\s)", part):
        if m.group(1) not in NOT_A_NAME and not NOUN.search(m.group(1)):
            return True
    return bool(re.search(r"\b(?:for|about|with|on|of|für|über|mit|von|bei|pour|para|sobre) ([A-ZÀ-Ý][a-zà-ÿ]{2,20})\b", part)) and not GERMAN.search(part) and not set(re.findall(r"\b(?:for|about|with|on|of|für|über|mit|von|bei|pour|para|sobre) ([A-ZÀ-Ý][a-zà-ÿ]{2,20})\b", part)) <= NOT_A_NAME


MONEY = r"(?:[€£$₹]\s?)?\d{2,3}[.,' ]?\d{3}\b(?:\s?(?:€|eur|usd|gbp|chf|inr))?"
MATTERS = [(how, level, re.compile(pattern)) for how, level, pattern in (
    ("sickness of a person in a sentence", LIKELY, r"(?i)\b(?:surgery|operated on|(?:after|before|for) (?:the|an|his|her) operation|burn-?out|depression|chemo\w*|cancer|pregnan(?:t|cy)|miscarriage|rehab\w*|sick leave|(?:the|his|her) drinking|addiction|therapy|doctor'?s? (?:note|appointment)|off sick|sick (?:since|until|for|again)|"
     r"krankgeschrieben|krankschreibung|attest|krank\b[^\n]{0,60}\b(?:bis|seit|wochen|monat\w*)|(?:seit|wochen|bis)\b[^\n]{0,30}\bkrank|schwanger\w*|reha\b|therapie|alkohol\w*|arrêt (?:de travail|maladie)|enceinte|dépression|(?:de )?baja (?:médica|por|desde|hasta)|operación|embarazada|depresión|malattia|ziekteverlof|zwanger)\b"),
    ("warning or end of a contract in a sentence", LIKELY, r"(?i)\b(?:(?:first|second|final|last|formal|written) (?:written )?warning|warning letter|did(?: not|n't) pass (?:the |his |her )?probation\w*|(?:fail(?:ed|s)?|end|extend\w*) (?:the |his |her )?probation\w*|(?:let|letting) (?:him|her|them|[A-ZÀ-Ý]\w+) go\b|dismissal of|will be dismissed|"
     r"terminate (?:him|her|the contract (?:of|with))|hr (?:is |was |has been )?informed|hr knows|disciplinary|harass\w+|divorce|scheidung|complaints? against|beschwerden? gegen|garnish\w*|court order\b[^\n]{0,60}\b(?:wage|salary|pay)\w*|performance improvement plan|\bpip\b|severance|abmahnung|lohnpfändung|pfändung|probezeit nicht (?:bestanden|überstanden)|aufhebungsvertrag|"
     r"(?:uns|werden|wollen)\b[^\n]{0,60}\btrennen|trennung von|(?:wird|haben|ist)\b[^\n]{0,40}\bgekündigt|kündigung (?:von|für|an)|avertissement (?:écrit|à)|licencie(?:r|ment|é|e)\b|despid\w+|despedir|amonestación|no (?:ha )?super(?:a|ó|ado) el periodo de prueba|licenziament\w+|ontslag)\b"),
    ("pay of a person in a sentence", LIKELY, r"(?i)\b(?:asked for \d{1,2} ?(?:%|percent)|(?:earns?|gets|makes|verdient|bekommt|gagne|gana|cobra)\s+(?:now |jetzt |about |only |nur |ya |\w+ )?" + MONEY + r"|(?:go|raise|raised|went|gone|up|erhöh\w*|auf|to) (?:to |auf )?" + MONEY + r" (?:but not|max|at the moment|from)|(?:now|currently|base|salary|gehalt|salaire|sueldo|salario|ctc)\s+(?:is |of |on |at |von |de |bei |auf )" + MONEY +
     r"|(?:subi\w+|aument\w+|augment\w+)[^\n]{0,30}(?:sueldo|salario|salaire)[^\n]{0,10} " + MONEY + r"|gehaltserhöhung|one-time payment of|einmalzahlung|(?:raise|increase|erhöhung|augmentation|subida|aumento)\b[^\n]{0,40}\b\d{1,2}(?:[.,]\d)? ?(?:%|percent|prozent)|" + MONEY + r" (?:now\?|at the moment|brutto|gross)|rating will be|will be rated|(?:bonus|prämie|prime)\b[^\n]{0,30}" + MONEY + r"|counter ?offer|gegenangebot)"),
)]
TO_YOU = re.compile(r"(?i)\b(?:this is (?:a|your) (?:first|second|final|formal|written)[^\n]{0,20}warning|we (?:regret|are sorry) to inform you[^\n]{0,80}(?:employment|contract|position)|your employment (?:will|with)[^\n]{0,60}(?:end|terminat)\w*|terminate your (?:employment|contract)|erhalten sie (?:hiermit )?eine abmahnung|(?:mahnen|kündigen) (?:wir|ich)[^\n]{0,60}(?:sie|ihnen|ihr|arbeitsverhältnis)|"
                    r"kündigen wir das[^\n]{0,40}arbeitsverhältnis|your probation(?:ary)? period (?:has been|is|will be) (?:extended|ended|not)|(?:notifions|adressons)[^\n]{0,40}(?:avertissement|licenciement)|(?:le|les) comunicamos[^\n]{0,60}(?:despido|amonestación|extinción))")
THINGS = re.compile(r"(?i)\b(?:dep(?:ar)?t(?:ment)?|abteilung|cost cent\w+|kostenstelle|business unit|standort|country|land|pays|job family|grade|position|role|vendors?|suppliers?|products?|compan(?:y|ies)|customers?|clients?|projects?|tools?|items?|parts?|lieferant\w*|produkt\w*|artikel\w*|kunden?|firma|fournisseurs?|produits?|proveedor\w*)\b")
FIRM = re.compile(r"\b(?:GmbH|AG|KG|Inc|Ltd|LLC|LLP|Corp|Co|Pvt|SA|SARL|SAS|SpA|Srl|BV|NV|AB|Oy|plc|PLC|Limited|Technologies|Systems|Solutions|Group|Services|Labs?)\b\.?$")
AGAINST = re.compile(r"\bsuppliers?\b|\bvendors?\b|\blieferanten?\b|\bfournisseurs?\b|the company pays|is payable after|(?:is|are) eligible|per diem|percentile|\bp50\b|sample size|headcount|we are hiring|job (?:opening|description|advert)|apply (?:now|by|before)|vacanc(?:y|ies)|candidates?|salary range|we offer a|we are looking for|your tasks|send (?:us )?your (?:papers|cv|application|resume)|wir suchen|wir bieten|ihre aufgaben|nous recherchons|buscamos|(?:offer|bieten|offrons|ofrecemos) [^\n]{0,30}(?:salary|gehalt|salaire|salario) (?:from|von|zwischen|between|de|entre)|equal opportunity|how to|faq|frequently asked|polic(?:y|ies)|guidelines?|template|survey|average salary|median|"
                     r"all employees|every employee|each employee|stellenanzeige|bewerbung|richtlinie|offre d'emploi")
RATED = re.compile(r"(?:総合評価|评分|等级)[^\n\d]{0,6}[1-5SABCD]\b|rating[^\n:=]{0,40}?(?:[:=]|\bis\b|\bwas\b)\s*[\"'“‘]?(?:[1-5](?:\.\d)?\b|[a-e]\b|exceeds|meets|below|outstanding|needs|excellent|good|poor)|not confirmed|probation (?:is |was |has been )?extended|calificación\W{1,4}\S|bewertung\W{1,4}\S|appréciation\W{1,4}\S|"
                   r"rating\W{1,6}(?:[1-5](?:\.\d)?\b|[a-e]\b|exceeds|meets|below|outstanding|needs)|(?:exceeds|meets|below) expectations|note\W{1,4}[1-6]\b|gesamtbewertung\W{1,4}\S")
LINE_PAY = re.compile(r"(?m)^[ \t\-*•]{0,4}([A-ZÀ-Ý][\w'’.\-]+(?: [A-ZÀ-Ý][\w'’.\-]*)?),?[ :\-–]{1,4}[^\n]{0,30}?\d+(?:[.,]\d+)?\s?(?:LPA|lpa|lakhs?|k\b|%|EUR|€|INR|USD|\$)")
PAY_TALK = r"(?<![a-z])(?:lpa|ctc|increments?|hikes?|raises?|salary|salaries|bonus|lakhs?|gehalt\w*|erhöhung|augmentation|aumento)(?![a-z])"
TALK_LINE = re.compile(r"(" + A_NAME + r")[^\n]{0,40}?(?<![\d.])(?:\d{1,3}(?:[.,]\d{1,2})?\s?(?:%|percent|lakhs?|lacs?|lpa|LPA|k\b)|(?:₹|€|£|\$|EUR|USD|INR|Rs\.?)\s?\d[\d,.]{2,})")
SAID_LINE = re.compile(r"(?m)^[ \t\-*•\d.)]{0,6}(" + A_NAME + r")\s*(?::|-|–|->|=>|,|\|)\s*([^\n]{2,200})$")
JUDGED = re.compile(r"(?i)^(?:[1-5](?:\.\d)?|[A-E][+\-]?)\b|\b(?:ready|rating|rated|weak|strong|poor|excellent|outstanding|pip|let go|exit|promote|keep|below|above|meets|exceeds|solid|struggl\w+|improve\w*|warning|top|bottom)\b")
MARK = re.compile(r"(?i)^(?:(?:partially |fully |partly |far )?(?:meets|exceeds|below)(?: (?:all |most )?expectations)?|outstanding|needs improvement|unsatisfactory|(?:nicht |teilweise |voll )?erfüllt|übertroffen|atteint|dépassé|partiellement atteint|insuffisant|supera|cumple|no cumple|(?:très )?satisfaisant)$")
WORK = (r"(?i)\b(?:deliver(?:s|ed)?|on time|guidance|without being asked|deadlines?|arguments? with|self-?reliant|independent(?:ly)?|learnability|hard-?working|(?:needs? to |should |must )improve|strong grip|reliabl[ey]|proactive|attitude|punctual|team player|"
        r"missed|careless|quality of (?:his|her|their) work|calmed|took over|zuverlässig|selbst(?:st)?ändig|termine|engagiert|pünktlich|unzuverlässig|autonome|rigoureux|délais|fiable|à l'heure|puntual|autónom[oa]|plazos|responsable|supervisión|(?:hält|halten) termine|besoin de supervision|has worked in my team|less happy)\b|納期|指示が必要|技術力|貢献|報告も不足|按时|需要监督")
WORK_LINE = re.compile(r"(?m)^[ \t\-*•\d.)]{0,6}([\u3040-\u30ff\u4e00-\u9fff]{1,6}|[A-ZÀ-Ý][\w'’\-]+(?: [A-ZÀ-Ý][\w'’.\-]*){0,2})\s*(?::|-|–|->|=>|\|)\s*([^\n]{8,300})$")
ABOUT = re.compile(r"\b[A-ZÀ-Ý][\w'’\-]+(?: \(\w+\))? (?:needs|is|has|hält|informiert|liefert|arbeitet|delivers|misses|took|does|did|was|shows|fails|should|must|ist|hat|braucht|sollte|est|doit|necesita|debe)\b")
MOVED = re.compile(r"(?<![\w\-])(?!From\b)[A-ZÀ-Ý][\w'’]{1,30}(?:-[\w'’]{1,30})?,? (?:from|von|de|desde)(?: currently| derzeit)? (?:[A-Z]{3} |[€£$₹]\s?)?\d[\d.,]*\s?(?:k|lpa|lakhs?|€|eur|usd|gbp|inr|%)? (?:to|auf|à|a) (?:[A-Z]{3} |[€£$₹]\s?)?\d[\d.,]*\s?(?:k|lpa|lakhs?|€|eur|usd|gbp|inr)\b", re.I)
STEPS = re.compile(r"(?m)^[ \t\-*•]{0,4}([A-ZÀ-Ý][\w'’\-]+(?: [A-ZÀ-Ý][\w'’.\-]*)?)[ \t:]{1,20}(\d+(?:[.,]\d+)?)\s*(?:->|=>|→|to)\s*(\d+(?:[.,]\d+)?)\s*$")
NAME_AMOUNTS = re.compile(r"(?m)^[^\n]{0,24}?" + A_NAME + r"[^\n]{0,60}?(?:\s\d{1,3}(?:[.,']\d{3})*[.,]\d\d){1,6}\s*$")
OWN_ACCOUNT = re.compile(r"(?i)\b(?:my|mein\w*|mon|ma|mi|meu|minha|mio|new|neue\w*|nouveau|nouvelle|nuev[oa])\b[^\n]{0,24}\b(?:iban|rib|account|bank\w*|konto\w*|cuenta|conta|conto)|salary|gehalt|lohn|salaire|payroll|salario|salário|stipendio")
ONE_NAME = re.compile(r"(?m)^[#*\- \t]{0,5}(?:[A-ZÀ-Ý][\w'’\-]+,? [A-ZÀ-Ý][\w'’.\-]*(?: [A-ZÀ-Ý][\w'’\-]+)?|[A-ZÀ-Ý]\. [A-ZÀ-Ý]\w+)\s*:?\s*$")
IBAN = re.compile(r"\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,3})?\b")
AADHAAR = re.compile(r"(?<!\d)[2-9]\d{3}[ \-]?\d{4}[ \-]?\d{4}(?!\d)")
PAN = re.compile(r"\b[A-Z]{3}[ABCFGHLJPT][A-Z]\d{4}[A-Z]\b")
IBAN_LENGTH = {"AT": 20, "BE": 16, "CH": 21, "CZ": 24, "DE": 22, "DK": 18, "ES": 24, "FI": 18, "FR": 27, "GB": 22, "IE": 22, "IT": 27, "LU": 20, "NL": 18, "NO": 15, "PL": 28, "PT": 25, "SE": 24, "AE": 23, "SG": 0}
D = [[0, 1, 2, 3, 4, 5, 6, 7, 8, 9], [1, 2, 3, 4, 0, 6, 7, 8, 9, 5], [2, 3, 4, 0, 1, 7, 8, 9, 5, 6], [3, 4, 0, 1, 2, 8, 9, 5, 6, 7], [4, 0, 1, 2, 3, 9, 5, 6, 7, 8],
     [5, 9, 8, 7, 6, 0, 4, 3, 2, 1], [6, 5, 9, 8, 7, 1, 0, 4, 3, 2], [7, 6, 5, 9, 8, 2, 1, 0, 4, 3], [8, 7, 6, 5, 9, 3, 2, 1, 0, 4], [9, 8, 7, 6, 5, 4, 3, 2, 1, 0]]
P = [[0, 1, 2, 3, 4, 5, 6, 7, 8, 9], [1, 5, 7, 6, 2, 8, 3, 0, 9, 4], [5, 8, 0, 3, 7, 9, 6, 1, 4, 2], [8, 9, 1, 6, 0, 4, 3, 5, 2, 7],
     [9, 4, 5, 3, 1, 2, 6, 8, 7, 0], [4, 2, 8, 6, 5, 7, 3, 9, 0, 1], [2, 7, 9, 3, 8, 0, 6, 4, 1, 5], [7, 0, 4, 6, 9, 1, 3, 2, 5, 8]]

def verhoeff_ok(digits):
    check = 0
    for i, ch in enumerate(reversed(digits)):
        check = D[check][P[i % 8][int(ch)]]
    return check == 0

def iban_ok(value):
    if IBAN_LENGTH.get(value[:2]) != len(value):
        return False
    return int("".join(str(int(ch, 36)) for ch in value[4:] + value[:4])) % 97 == 1

def luhn_ok(digits):
    total = 0
    for i, ch in enumerate(reversed(digits)):
        n = int(ch) * (2 if i % 2 else 1)
        total += n - 9 if n > 9 else n
    return total % 10 == 0


def tax_id_ok(digits):
    """German tax number: eleven digits, the last one checks the others."""
    product = 10
    for ch in digits[:10]:
        product = ((int(ch) + product) % 10 or 10) * 2 % 11
    return (11 - product) % 10 == int(digits[10]) and digits[0] != "0"


def fiscal_ok(code):
    """Italian codice fiscale: the last letter checks the others."""
    odd = dict(zip("0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ", [1, 0, 5, 7, 9, 13, 15, 17, 19, 21, 1, 0, 5, 7, 9, 13, 15, 17, 19, 21, 2, 4, 18, 20, 11, 3, 6, 8, 12, 14, 16, 10, 22, 25, 24, 23]))
    even = lambda ch: int(ch) if ch.isdigit() else ord(ch) - 65  # noqa: E731
    return chr(65 + sum(odd[ch] if i % 2 == 0 else even(ch) for i, ch in enumerate(code[:15])) % 26) == code[15]


def cpf_ok(digits):
    """Brazilian CPF: the last two digits check the others."""
    check = lambda n: (sum(int(d) * (n + 1 - i) for i, d in enumerate(digits[:n])) * 10 % 11) % 10  # noqa: E731
    return len(set(digits)) > 1 and check(9) == int(digits[9]) and check(10) == int(digits[10])


CARD_WORD = re.compile(r"\b(?:cards?|visa|mastercard|amex|cvv|cvc|kreditkarte|carte bancaire|tarjeta)\b")
CARD = re.compile(r"(?<![\d.\-])(?:4\d{3}|5[1-5]\d{2}|2[2-7]\d{2}|6\d{3})[ \-]?\d{4}[ \-]?\d{4}[ \-]?\d{4}(?![\d.\-])|(?<![\d.\-])3[47]\d{2}[ \-]?\d{6}[ \-]?\d{5}(?![\d.\-])")
NATIONAL = [
    ("German tax number", r"steuer", re.compile(r"(?<!\d)\d{2} ?\d{3} ?\d{3} ?\d{3}(?!\d)"), tax_id_ok),
    ("French social security number", r"s[ée]curit[ée] sociale|\bnir\b|n° ?ss", re.compile(r"(?<!\d)[12] ?\d{2} ?(?:0[1-9]|1[0-2]) ?\d{2} ?\d{3} ?\d{3} ?\d{2}(?!\d)"), lambda v: 97 - int(v[:13]) % 97 == int(v[13:])),
    ("Spanish identity number", r"\b(?:dni|nie|nif)\b", re.compile(r"(?<![\w])(?:\d{8}|[XYZ]\d{7})[ \-]?[A-Z](?!\w)"), lambda v: "TRWAGMYFPDXBNJZSQVHLCKE"[int(v[:-1].translate({88: "0", 89: "1", 90: "2"})) % 23] == v[-1]),
    ("Italian tax number", r"fiscale|\bcf\b", re.compile(r"\b[A-Z]{6}\d{2}[A-Z]\d{2}[A-Z]\d{3}[A-Z]\b"), fiscal_ok),
    ("Brazilian tax number", r"\bcpf\b", re.compile(r"(?<!\d)\d{3}\.?\d{3}\.?\d{3}-?\d{2}(?!\d)"), cpf_ok),
    ("US social security number", r"\bssn\b|social security", re.compile(r"(?<![\d\-])(?!000|666|9)\d{3}-(?!00)\d{2}-(?!0000)\d{4}(?![\d\-])"), lambda v: len(set(v)) > 2),
    ("British insurance number", r"national insurance|\bni (?:no|number)|\bnino\b", re.compile(r"\b(?![DFIQUV])[A-Z](?![DFIQUVO])[A-Z] ?\d{2} ?\d{2} ?\d{2} ?[A-D]\b"), lambda v: True),
    ("Swiss insurance number", r"\bahv\b|\bavs\b", re.compile(r"(?<!\d)756\.?\d{4}\.?\d{4}\.?\d{2}(?!\d)"), lambda v: (10 - sum(int(d) * (3 if i % 2 else 1) for i, d in enumerate(v[:12]))) % 10 == int(v[12])),
]


def is_number(text):
    text = re.sub(r"(?i)[₹€£$%]|\b(?:rs|inr|eur|usd|gbp|chf|lpa|pa|lakhs?)\b\.?|/-|\s", "", text)
    return bool(re.match(r"^[+\-]?\d[\d.,']*(?:e[+\-]?\d+)?$", text, re.I))

def number_of(cell):
    digits = re.sub(r"[^\d.,]", "", cell)
    if not digits or not is_number(cell):
        return None
    digits = re.sub(r"[.,](?=\d{3}(?:\D|$))", "", digits).replace(",", ".")
    try:
        return float(digits if digits.count(".") < 2 else digits.replace(".", ""))
    except ValueError:
        return None


# ---- places ------------------------------------------------------------------------------------------------
KNOWN = set(""".netrc _netrc .pgpass .my.cnf .mylogin.cnf .git-credentials .config/git/credentials .aws/credentials .aws/config .azure/msal_token_cache.json .oci/config
.config/gcloud/application_default_credentials.json .kube/config .docker/config.json .npmrc .yarnrc.yml .pypirc .gem/credentials .cargo/credentials.toml .cargo/credentials .m2/settings.xml
.gradle/gradle.properties .terraform.d/credentials.tfrc.json .terraformrc .vault-token .config/gh/hosts.yml .config/glab-cli/config.yml .s3cfg .boto .config/rclone/rclone.conf .rclone.conf
.mc/config.json .smbcredentials .credentials .vnc/passwd .config/tigervnc/passwd .bash_history .zsh_history .history .tcsh_history .python_history .mysql_history .psql_history .viminfo .wgetrc .curlrc
.fetchmailrc .msmtprc .muttrc .offlineimaprc .p4tickets .p4enviro .cshrc .bashrc .profile .bash_profile .zshrc .login .env .codex/auth.json .claude/.credentials.json .gemini/oauth_creds.json
.config/github-copilot/apps.json .config/filezilla/sitemanager.xml .config/filezilla/recentservers.xml .ssh/config .ssh/id_rsa .ssh/id_dsa .ssh/id_ecdsa .ssh/id_ed25519 .ssh/identity""".split())
HISTORY = re.compile(r"(?:^|/)\.?(?:\w*_)?history$|\.(?:viminfo|lesshst)$")
SKIP_DIRS = {".snapshot", ".snapshots", "~snapshot", ".zfs", ".ckpt", ".Trash-0"}
PACKAGE = re.compile(r"(?:^|/)(?:node_modules|site-packages|dist-packages|vendor|third[-_]party|go/pkg/mod|\.cargo/registry|(?:mini|ana)conda\d?|miniforge\d?|pkgs|\.venv|venv|\.tox|\.cache|gems|\.m2/repository)/")
EXAMPLE_CODE = re.compile(r"(?i)(?:^|/)(?:tests?|testing|unittests?|spec|demos?|docs?|documentation|man\d?)/|(?:^|/)(?:test_[^/]*|[^/]*_test\.\w+)$")
EXAMPLE = re.compile(r"(?i)(?:^|/)(?:testdata|fixtures?|mocks?|examples?|samples?|tutorials?|templates?)/|(?:^|/)(?:changelog|copyright|licen[sc]es?|copying|authors)\b[^/]*$|(?:^|/)[^/]*\.(?:example|sample|template|dist|tmpl)$")
CODE = set("pm pl t pod vim nse luadoc xs awk py pyi pyx js mjs cjs ts tsx jsx java kt scala c h cc cpp hpp cxx cs go rs rb php swift m mm sv svh v vh vhd vhdl sc scala il lua r jl dart groovy hs ml erl ex clj el lisp vue svelte proto thrift css scss less".split())
BINARY = set("""o so a obj lib dll exe pyc class jar war gds gds2 oas oasis fsdb vcd shm wlf ndm sbpf png jpg jpeg gif bmp tif tiff ico webp heic mp3 mp4 mov avi mkv wav iso img vmdk qcow2 vdi
 h5 hdf5 npy npz parquet pkl pt onnx safetensors woff woff2 ttf otf eot rpm deb whl egg zst 7z rar bam cram fastq""".split())
KEYFILE = {"p12": "key container", "pfx": "key container", "jks": "key container", "keystore": "key container", "kdbx": "password database", "keytab": "Kerberos key file"}
ARCHIVE = {"zip", "tar", "tgz", "gz", "bz2", "tbz", "xz", "txz", "7z"}
SHEET, PAPER = {"xlsx", "xlsm", "xls", "ods", "csv", "tsv"}, {"docx", "doc", "odt", "pdf", "rtf", "pptx", "eml", "msg", "txt", "html", "htm", "zip"}
NAME_PARTS = re.compile(r"[A-Z]+(?=[A-Z][a-z])|[A-Z]?[a-z]+|[A-Z]+|\d+|[^\W\d_]+")
NAME_SECRET = re.compile(r"(?i)(?<![a-z])(?:passw(?:or)?ds?|passwort|pw|pwd|pass|creds?|credentials?|logins?|zugang(?:sdaten)?|secrets?|kennwort|accounts?|mdp)(?![a-z])")


class GiveUp(Exception):
    """A file that is left alone. The text says why and is counted in the summary."""


# ---- reading without touching --------------------------------------------------------------------------------
READ = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOCTTY | os.O_CLOEXEC
NOATIME = getattr(os, "O_NOATIME", 0)
COUNT = collections.Counter()

def open_quiet(name, dir_fd, extra=0):
    """O_NOATIME keeps the access time, but the system allows it only to the owner of the file or a privileged account."""
    COUNT["open"] += 1
    try:
        return os.open(name, READ | extra | NOATIME, dir_fd=dir_fd)
    except PermissionError:
        COUNT["open"] += 1
        return os.open(name, READ | extra, dir_fd=dir_fd)

def open_file(name, dir_fd, seen):
    fd = open_quiet(name, dir_fd)
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode) or (st.st_dev, st.st_ino) != (seen.dev, seen.ino):
        os.close(fd)
        raise GiveUp("changed while it was looked at")
    return fd

def read_part(fd, size, limit, tail=0):
    parts, got = [], 0
    while got < limit:
        COUNT["read"] += 1
        piece = os.read(fd, min(limit - got, 1 << 20))
        if not piece:
            break
        parts.append(piece)
        got += len(piece)
    if tail and size > got:
        COUNT["read"] += 1
        parts.append(b"\n" + os.pread(fd, tail, max(got, size - tail)))
    data = b"".join(parts)
    COUNT["bytes"] += len(data)
    return data

def to_text(raw):
    if raw[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return raw.decode("utf-16", "replace")
    if b"\0" in raw[:4096]:
        return raw.decode("utf-16-le", "replace") if raw[1:400:2].count(0) > 150 else None
    try:
        return raw.decode("utf-8-sig")
    except UnicodeDecodeError as err:
        return raw.decode("utf-8", "replace") if len(raw) - err.start < 4 or raw[err.start:err.start + 200].count(b"\n") == 0 and err.start > 1000 else raw.decode("cp1252", "replace")


# ---- files that hold other files or tables --------------------------------------------------------------------
def unzip(archive, info, budget):
    """One part of a packed file, never more than the budget, whatever its header claims."""
    if info.flag_bits & 1:
        raise GiveUp("protected with a password")
    with archive.open(info) as part:
        data = part.read(budget[0] + 1)
    if len(data) > budget[0]:
        raise GiveUp("unpacks to more than the limit")
    budget[0] -= len(data)
    return data

def xml_events(data, start, end, chars):
    parser = expat.ParserCreate()

    def refuse(*_):
        raise GiveUp("document with its own entities")
    parser.StartDoctypeDeclHandler = refuse
    parser.StartElementHandler = lambda name, attrs: start(name.rsplit(":", 1)[-1], attrs)
    parser.EndElementHandler = lambda name: end(name.rsplit(":", 1)[-1])
    parser.CharacterDataHandler = chars
    try:
        parser.Parse(data, True)
    except expat.ExpatError:
        raise GiveUp("damaged document")

def text_of_xml(data, breaks=("p", "h", "tr", "table-row", "br"), tabs=("tc", "table-cell", "tab")):
    """Text of a Word, PowerPoint or OpenDocument part: one line per paragraph, table cells joined by tabs."""
    out, depth = [], [0]

    def start(name, attrs):
        if name in ("tc", "table-cell"):
            depth[0] += 1

    def end(name):
        if name in ("tc", "table-cell"):
            depth[0] -= 1
        if name in tabs:
            out.append("\t")
        elif name in breaks:
            out.append(" " if depth[0] else "\n")
    xml_events(data, start, end, out.append)
    return "".join(out)

def rows_of_sheet(data, shared):
    rows, row, cell = [], [], {"t": None, "v": [], "on": False, "col": 0}

    def start(name, attrs):
        if name == "row":
            del row[:]
        elif name == "c":
            letters = re.match(r"[A-Z]*", attrs.get("r", "")).group(0)
            col = 0
            for ch in letters:
                col = col * 26 + ord(ch) - 64
            cell.update(t=attrs.get("t"), v=[], col=min(col or len(row) + 1, 200))
        elif name in ("v", "t"):
            cell["on"] = True

    def end(name):
        if name in ("v", "t"):
            cell["on"] = False
        elif name == "c":
            value = "".join(cell["v"])
            if cell["t"] == "s":
                value = shared[int(value)] if value.isdigit() and int(value) < len(shared) else ""
            while len(row) < cell["col"] - 1:
                row.append("")
            row.append(value)
        elif name == "row" and len(rows) < LIMITS["rows"]:
            rows.append(list(row))
    xml_events(data, start, end, lambda text: cell["v"].append(text) if cell["on"] else None)
    return rows

def shared_strings(data):
    out, now = [], []

    def end(name):
        if name == "si":
            out.append("".join(now))
            del now[:]
    xml_events(data, lambda n, a: None, end, now.append)
    return out

def office(archive):
    """Texts and tables of an Office or OpenDocument file, or None when the packed file is something else."""
    parts = archive.infolist()
    if len(parts) > LIMITS["members"] * 10:
        raise GiveUp("too many parts")
    names, texts, tables, budget = {p.filename: p for p in parts}, [], [], [LIMITS["unpacked_bytes"]]
    if "xl/workbook.xml" in names:
        shared = shared_strings(unzip(archive, names["xl/sharedStrings.xml"], budget)) if "xl/sharedStrings.xml" in names else []
        for part in sorted(n for n in names if re.match(r"xl/worksheets/sheet\d+\.xml$", n))[:20]:
            tables.append(rows_of_sheet(unzip(archive, names[part], budget), shared))
    elif "word/document.xml" in names or "ppt/presentation.xml" in names or "content.xml" in names:
        wanted = [n for n in names if re.match(r"word/(?:document|header\d*|footer\d*|comments|footnotes)\.xml$|ppt/(?:slides|notesSlides)/\w+\.xml$|content\.xml$", n)]
        for part in sorted(wanted)[:LIMITS["members"]]:
            texts.append(text_of_xml(unzip(archive, names[part], budget)))
    else:
        return None
    return texts, tables

def old_office(raw):
    """Old Word and Excel files: only the words in them, not the numbers."""
    if "EncryptedPackage".encode("utf-16-le") in raw:
        raise GiveUp("protected with a password")
    wide = re.findall(rb"(?:[\x20-\x7e\xc0-\xff]\0){4,}", raw)
    thin = re.findall(rb"[\x20-\x7e\xc0-\xff\x0d\x09]{6,}", raw)
    return "\n".join([w.decode("utf-16-le", "replace") for w in wide[:20000]] + [t.decode("cp1252", "replace") for t in thin[:20000]])

def old_excel(raw):
    """Cells of an old Excel file. Returns None when it is another kind of file."""
    u16, u32 = (lambda i: struct.unpack_from("<H", raw, i)[0]), (lambda i: struct.unpack_from("<I", raw, i)[0])
    sector, mini, cutoff = 1 << u16(30), 1 << u16(32), u32(56)
    table = [s for s in struct.unpack_from("<109I", raw, 76) if s < 0xFFFFFFF0]
    more = u32(68)
    while more < 0xFFFFFFF0 and len(table) < 5000:
        part = struct.unpack_from("<%dI" % (sector // 4), raw, (more + 1) * sector)
        table += [s for s in part[:-1] if s < 0xFFFFFFF0]
        more = part[-1]
    fat = [v for s in table for v in struct.unpack_from("<%dI" % (sector // 4), raw, (s + 1) * sector)]

    def chain(first, links, size, base, shift):
        out, seen = [], 0
        while first < len(links) and seen < 200000:
            out.append(base[(first + shift) * size:(first + shift + 1) * size])
            first, seen = links[first], seen + 1
        return b"".join(out)
    folder = chain(u32(48), fat, sector, raw, 1)
    entries = {folder[i:i + struct.unpack_from("<H", folder, i + 64)[0] - 2].decode("utf-16-le", "ignore"): struct.unpack_from("<II", folder, i + 116) for i in range(0, len(folder) - 127, 128) if 2 < struct.unpack_from("<H", folder, i + 64)[0] <= 64}
    if "EncryptedPackage" in entries:
        raise GiveUp("protected with a password")
    where = entries.get("Workbook") or entries.get("Book")
    if not where:
        return None
    if where[1] < cutoff and "Root Entry" in entries:
        small = chain(entries["Root Entry"][0], fat, sector, raw, 1)
        links = chain(u32(60), fat, sector, raw, 1)
        book = chain(where[0], struct.unpack("<%dI" % (len(links) // 4), links), mini, small, 0)[:where[1]]
    else:
        book = chain(where[0], fat, sector, raw, 1)[:where[1]]
    records, at = [], 0
    while at + 4 <= len(book) and len(records) < 500000:
        kind, size = struct.unpack_from("<HH", book, at)
        records.append((kind, book[at + 4:at + 4 + size]))
        at += 4 + size
    strings, sheets, cells = [], [], None

    def rk(v):
        x = struct.unpack("<d", b"\0\0\0\0" + struct.pack("<I", v & 0xFFFFFFFC))[0] if not v & 2 else float(struct.unpack("<i", struct.pack("<I", v))[0] >> 2)
        return x / 100 if v & 1 else x
    for number, (kind, data) in enumerate(records):
        if kind == 0x2F:
            raise GiveUp("protected with a password")
        if kind == 0xFC:
            parts = [data[8:]]
            for later in records[number + 1:]:
                if later[0] != 0x3C:
                    break
                parts.append(later[1])
            part, pos = 0, 0
            while part < len(parts) and len(strings) < 100000:
                if pos >= len(parts[part]) - 2:
                    part, pos = part + 1, 0
                    continue
                count, flags = struct.unpack_from("<HB", parts[part], pos)
                pos += 3
                runs = ext = 0
                if flags & 8:
                    runs, pos = struct.unpack_from("<H", parts[part], pos)[0], pos + 2
                if flags & 4:
                    ext, pos = struct.unpack_from("<I", parts[part], pos)[0], pos + 4
                text, wide = "", flags & 1
                while count and part < len(parts):
                    take = min(count, (len(parts[part]) - pos) // (2 if wide else 1))
                    text += parts[part][pos:pos + take * (2 if wide else 1)].decode("utf-16-le" if wide else "latin-1", "replace")
                    pos, count = pos + take * (2 if wide else 1), count - take
                    if count:
                        part, pos = part + 1, 1
                        wide = parts[part][0] & 1 if part < len(parts) and parts[part] else 0
                pos += runs * 4 + ext
                strings.append(text)
        elif kind == 0x809:
            cells = collections.defaultdict(dict)
            sheets.append(cells)
        elif cells is not None and len(data) >= 10 and struct.unpack_from("<H", data)[0] < 5000:
            row, col = struct.unpack_from("<HH", data)
            if kind == 0xFD and struct.unpack_from("<I", data, 6)[0] < len(strings):
                cells[row][col] = strings[struct.unpack_from("<I", data, 6)[0]]
            elif kind == 0x203 and len(data) >= 14:
                cells[row][col] = "%.10g" % struct.unpack_from("<d", data, 6)[0]
            elif kind == 0x27E:
                cells[row][col] = "%.10g" % rk(struct.unpack_from("<I", data, 6)[0])
            elif kind == 0xBD:
                for i in range((len(data) - 6) // 6):
                    cells[row][col + i] = "%.10g" % rk(struct.unpack_from("<I", data, 6 + i * 6)[0])
            elif kind == 0x204:
                size, wide = struct.unpack_from("<HB", data, 6)
                cells[row][col] = data[9:].decode("utf-16-le" if wide & 1 else "latin-1", "replace")[:size]
    return [[[sheet[r].get(c, "") for c in range(min(max(sheet[r]) + 1, 200))] for r in sorted(sheet)][:LIMITS["rows"]] for sheet in sheets if sheet]

def database(raw):
    """Tables of an SQLite file, opened from memory: nothing is written beside the original."""
    base = sqlite3.connect(":memory:")
    if not hasattr(base, "deserialize"):
        return None
    try:
        base.deserialize(raw)
        base.execute("PRAGMA trusted_schema=OFF")
        base.set_progress_handler(lambda: None, 1000)
        tables = []
        for (name,) in base.execute("SELECT name FROM sqlite_master WHERE type='table' LIMIT 200").fetchall():
            cursor = base.execute('SELECT * FROM "%s" LIMIT 200' % name.replace('"', '""'))
            tables.append([[spaced(d[0]) for d in cursor.description]] + [["" if c is None or isinstance(c, bytes) else str(c)[:300] for c in row] for row in cursor])
        return tables
    except (sqlite3.Error, UnicodeDecodeError):
        raise GiveUp("damaged or unknown packed file")
    finally:
        base.close()

def printable_runs(raw):
    return "\n".join(m.decode("utf-8", "replace") for m in re.findall(rb"[\x20-\x7e\xc2-\xf4\x80-\xbf\t]{5,}", raw)[:20000])

def unpack_stream(raw):
    limit = LIMITS["text_bytes"] * 8
    try:
        if raw[:2] == b"\x1f\x8b":
            return zlib.decompressobj(31).decompress(raw, limit)
        if raw[:3] == b"BZh":
            return bz2.BZ2Decompressor().decompress(raw, limit)
        return lzma.LZMADecompressor(memlimit=64 << 20).decompress(raw, limit)
    except (zlib.error, OSError, lzma.LZMAError, EOFError):
        raise GiveUp("damaged or unknown packed file")

def pdf_text(raw):
    """Through a pipe, so that the helper never opens the file and leaves no access time."""
    def cage():
        for what, size in ((resource.RLIMIT_AS, 600 << 20), (resource.RLIMIT_CPU, 5), (resource.RLIMIT_FSIZE, 32 << 20), (resource.RLIMIT_CORE, 0)):
            resource.setrlimit(what, (size, size))
    try:
        done = subprocess.run(["pdftotext", "-q", "-layout", "-l", "20", "-", "-"], input=raw, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=10, preexec_fn=cage)
    except (OSError, subprocess.TimeoutExpired):
        raise GiveUp("PDF, and pdftotext is missing or too slow")
    if done.returncode:
        raise GiveUp("PDF is damaged or protected with a password")
    text = done.stdout[:LIMITS["text_bytes"] * 2].decode("utf-8", "replace")
    if len(text.strip()) < 20:
        raise GiveUp("PDF without text, probably scanned")
    return text

def spaced(name):
    return " ".join(NAME_PARTS.findall(str(name))).lower() or str(name)

def json_parts(text):
    lines, tables, budget = [], [], [30000]

    def walk(value, key, depth):
        budget[0] -= 1
        if budget[0] < 0 or depth > 40:
            return
        if isinstance(value, dict):
            low = {str(k).lower(): k for k in value}
            if "cell_type" in low and "source" in low:
                source = value[low["source"]]
                lines.append("".join(map(str, source)) if isinstance(source, list) else str(source))
                return
            name = next((value[low[k]] for k in ("key", "name", "field") if isinstance(value.get(low.get(k)), str)), None)
            if name and isinstance(value.get(low.get("value")), (str, int, float)):
                lines.append("%s: %s" % (name, value[low["value"]]))
            group = key + " " if key and (PAID.search(spaced(key)) or re.match(r"(?i)comp(?:ensation)?$", key)) else ""
            for k, v in value.items():
                walk(v, group + str(k), depth + 1)
        elif isinstance(value, list):
            rows = [x for x in value[:LIMITS["rows"]] if isinstance(x, dict)]
            if len(rows) >= 2:
                heads = list(rows[0])[:60]
                tables.append([[spaced(h) for h in heads]] + [["" if isinstance(x.get(h), (dict, list, type(None))) else str(x.get(h)) for h in heads] for x in rows])
            for v in value:
                walk(v, key, depth + 1)
        elif isinstance(value, str):
            lines.append('"auth": "%s"' % value if key == "auth" else value if "\n" in value or " " in value and len(value) > 60 else "%s: %s" % (key, value))
        elif value is not None and not isinstance(value, bool):
            lines.append("%s: %s" % (key, value))
    try:
        walk(json.loads(text), "", 0)
    except (ValueError, RecursionError):
        rows = []
        for line in text.split("\n")[:LIMITS["rows"]]:
            try:
                item = json.loads(line) if line.strip() else None
            except (ValueError, RecursionError):
                return None
            if isinstance(item, dict):
                rows.append(item)
        if not rows:
            return None
        walk(rows, "", 0)
    return "\n".join(lines), tables

def xml_parts(raw):
    lines, stack, groups = [], [], collections.OrderedDict()

    def start(name, attrs):
        stack.append((name, attrs, [], collections.OrderedDict()))
        key = attrs.get("key") or attrs.get("name") or attrs.get("id")
        if key and "value" in attrs:
            lines.append("%s: %s" % (key, attrs["value"]))
        lines.extend("%s: %s" % (k, v) for k, v in list(attrs.items())[:40] if k != "value")

    def end(name):
        name, attrs, text, inner = stack.pop()
        text = "".join(text).strip()
        if attrs.get("encoding") == "base64":
            text = unwrap(text)
        if text:
            lines.append("%s: %s" % (attrs.get("key") or attrs.get("name") or name, text))
            if stack:
                stack[-1][3][name] = text
        elif inner and len(groups.setdefault(name, [])) < LIMITS["rows"]:
            groups[name].append(inner)
    try:
        xml_events(raw, start, end, lambda t: stack[-1][2].append(t) if stack else None)
    except (GiveUp, ValueError, LookupError):
        return None
    return "\n".join(lines), [[[spaced(h) for h in rows[0]]] + [[r.get(h, "") for h in rows[0]] for r in rows] for rows in groups.values() if len(rows) >= 2]

def sql_tables(text):
    out, columns = [], {}
    for match in re.finditer(r"(?is)create\s+table\s+(?:if\s+not\s+exists\s+)?[`\"\[]?([\w.]+)[`\"\]]?\s*\(([^;]{3,4000})", text):
        columns[match.group(1).lower()] = [c.strip().split()[0].strip("`\"[]") for c in re.split(r",(?![^()]*\))", match.group(2).rpartition(")")[0]) if c.strip()]
    for match in re.finditer(r"(?is)insert\s+into\s+[`\"\[]?([\w.]+)[`\"\]]?\s*(?:\(([^()]{2,2000})\))?\s*values\s*", text):
        heads = [c.strip(" `\"[]\n") for c in match.group(2).split(",")] if match.group(2) else columns.get(match.group(1).lower(), [])
        rows = []
        for item in re.finditer(r"\(((?:[^()']|'(?:[^']|'')*')*)\)", text[match.end():match.end() + 60000].split(";\n", 1)[0]):
            rows += list(csv.reader([re.sub(r"[\r\n\0]+", " ", item.group(1))], quotechar="'", skipinitialspace=True))
            if len(rows) > LIMITS["rows"]:
                break
        if heads and rows:
            out.append((heads, rows))
    for match in re.finditer(r"(?m)^COPY\s+\S+\s*\(([^()]{2,2000})\)\s+FROM\s+stdin;\n", text):
        body = text[match.end():match.end() + 60000].split("\n\\.", 1)[0]
        out.append(([c.strip(' "') for c in match.group(1).split(",")], [line.split("\t") for line in body.split("\n")[:LIMITS["rows"]]]))
    merged = collections.OrderedDict()
    for heads, rows in out:
        merged.setdefault(tuple(heads), []).extend(rows)
    return [[[spaced(h) for h in heads]] + rows for heads, rows in merged.items()][:20]

def unwrap(value):
    """A value that is only written in base64 is as open as plain text."""
    if re.match(r"^[A-Za-z0-9+/]{8,4000}={0,2}$", value) and len(value) % 4 == 0 and (value.endswith("=") or entropy(value) > 3):
        try:
            plain = base64.b64decode(value, validate=True).decode("utf-8")
            if len(plain) >= 4 and plain.isprintable() and re.match(r"^[\x20-\x7e]+$", plain) and re.search(r"[a-z0-9]{3}", plain):
                return plain
        except (ValueError, binascii.Error):
            pass
    return value

def decoded_lines(text):
    out = []
    for match in re.finditer(r"(?m)^\s*(?:-\s+)?([\w.\-;]{2,60}?)(?:::|-data:)\s*[\"']?([A-Za-z0-9+/]{8,20000}={0,2})[\"']?\s*$", text):
        try:
            out.append("%s: %s" % (match.group(1), base64.b64decode(match.group(2)).decode("utf-8")))
        except (ValueError, binascii.Error):
            continue
    return "\n" + "\n".join(out) + "\n" if out else ""

def kube_secret(text):
    out, plain = [], r"(?i)^(?:user\w*|login|host\w*|port|name|url|database|db|realm|region|ca\w*|tls\.crt|\w*\.crt|\.dockerconfigjson)$"
    for match in re.finditer(r"(?m)^\s+([\w.\-]{1,60}):\s*[\"']?([A-Za-z0-9+/]{4,4000}={0,2})[\"']?\s*$", text):
        try:
            name, value = match.group(1), base64.b64decode(match.group(2)).decode("utf-8")
            out.append("%s: %s" % (name, value))
            if not re.match(plain, name) and re.match(r"^\S{6,200}$", value):  # what stands in a Secret is meant to be one, whatever it is called
                out.append("password: %s" % value)
        except (ValueError, UnicodeDecodeError, binascii.Error):
            continue
    return "\n" + "\n".join(out)

SKIPPED = collections.Counter()

def parts_of(raw, name, ctx, depth=0):
    """(texts, tables) of any bytes whose format is known. One level of files inside files, then it stops and says so."""
    if depth > 2:
        SKIPPED["deep"] += 1
        return [], []
    if raw[:4] == b"PK\3\4":
        texts, tables, budget = [], [], [LIMITS["unpacked_bytes"]]
        try:
            with zipfile.ZipFile(io.BytesIO(raw)) as archive:
                document = office(archive)
                if document:
                    return document
                for number, part in enumerate(archive.infolist()):
                    if part.filename.endswith("/") or part.filename.rsplit(".", 1)[-1].lower() in BINARY:
                        continue
                    if number >= LIMITS["members"] or part.file_size > LIMITS["text_bytes"] * 4:
                        SKIPPED["large"] += 1
                        continue
                    more = parts_of(unzip(archive, part, budget), part.filename, ctx, depth + 1)
                    texts, tables = texts + more[0], tables + more[1]
        except (zipfile.BadZipFile, zlib.error, NotImplementedError, KeyError, ValueError, EOFError, RuntimeError):
            raise GiveUp("damaged or unknown packed file")
        return texts, tables
    if raw[:2] == b"\x1f\x8b" or raw[:3] == b"BZh" or raw[:6] == b"\xfd7zXZ\0":
        return parts_of(unpack_stream(raw), re.sub(r"\.\w+$", "", name), ctx, depth + 1)
    if raw[257:262] == b"ustar":
        texts, tables = [], []
        try:
            with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as archive:
                for number, member in enumerate(archive):
                    if not member.isreg() or member.name.rsplit(".", 1)[-1].lower() in BINARY:
                        continue
                    if number >= LIMITS["members"] * 10 or member.size > LIMITS["text_bytes"] * 4:
                        SKIPPED["large"] += 1
                        continue
                    more = parts_of(archive.extractfile(member).read(), member.name, ctx, depth + 1)
                    texts, tables = texts + more[0], tables + more[1]
        except (tarfile.TarError, EOFError, ValueError, AttributeError):
            SKIPPED["cut off"] += 1
        return texts, tables
    if raw[:5] == b"%PDF-":
        return [pdf_text(raw)], []
    if raw[:8] == b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1":
        try:
            sheets = old_excel(raw)
        except (struct.error, IndexError, ValueError):
            sheets = None
        return ([old_office(raw)], []) if sheets is None else ([], sheets)
    if raw[:16] == b"SQLite format 3\0":
        tables = database(raw)
        return ([printable_runs(raw)], []) if tables is None else ([], tables)
    if raw[:5] == b"b0VIM":
        return [printable_runs(raw)], []
    if ("/.git/objects/" in ctx["rel"]) and raw[:1] == b"\x78":
        try:
            plain = zlib.decompressobj().decompress(raw, LIMITS["text_bytes"] * 2)
        except zlib.error:
            raise GiveUp("damaged or unknown packed file")
        return parts_of(plain.split(b"\0", 1)[1], "", dict(ctx, rel=""), depth + 1) if plain[:5] == b"blob " else ([], [])
    if raw[:2] == b"K " and raw.rstrip()[-3:] == b"END":  # the login store of Subversion: every name and value with its length before it
        lines = raw.decode("utf-8", "replace").split("\n")
        return ["\n".join("%s: %s" % (lines[i + 1], lines[i + 3]) for i in range(0, len(lines) - 4, 4))], []
    ext = name.rsplit(".", 1)[-1].lower() if "." in name[1:] else ""
    if ext == "eml" or raw[:5] == b"From " or re.match(rb"(?:[\w\-]+:[^\n]*\n(?:[ \t][^\n]*\n)*){3,}\r?\n", raw[:20000]) and re.search(rb"(?im)^(?:subject|from):", raw[:20000]):
        return mail_parts(raw, ctx, depth)
    text = to_text(raw)
    if text is None:
        raise GiveUp("picture, program or other binary data")
    tables, start = [], text.lstrip("\ufeff \t\r\n")[:1]
    if start in ("{", "[") and ext not in CODE:
        made = json_parts(text)
        if made:
            return [made[0]], made[1]
        text = text.replace('\\"', '"').replace("\\n", "\n")
    elif ext in ("html", "htm") or re.match(r"(?is)\s*<(?:!doctype html|html)\b", text[:300]):
        text = re.sub(r"(?i)<a\b[^<>]{0,200}?href=\"([a-z]+://[^\"@\s]{1,200}@[^\"\s]{1,300})\"[^<>]*>", r" \1 ", text)
        text = re.sub(r"<[^<>]*>", " ", re.sub(r"(?i)</t[dh]>", "\t", re.sub(r"(?i)</(?:tr|p|div|li|h\d)>|<br\s*/?>", "\n", re.sub(r"(?is)<(script|style)\b.*?</\1>", " ", text))))
        text = html.unescape(text)
    elif text.startswith("{\\rtf"):
        text = re.sub(r"\\u(-?\d{1,5})\s?\??", lambda m: chr(int(m.group(1)) % 65536), re.sub(r"\\'([0-9a-fA-F]{2})", lambda m: bytes([int(m.group(1), 16)]).decode("cp1252", "replace"), text))
        text = re.sub(r"\\\*?[a-zA-Z]+-?\d* ?|[{}]", "", re.sub(r"\\(?:par|line|row)\b ?", "\n", re.sub(r"\\(?:cell|tab)\b ?", "\t", re.sub(r"\{\\(?:fonttbl|colortbl|stylesheet|\*)[^{}]*(?:\{[^{}]*\}[^{}]*)*\}", "", text))))
        text = text.encode("utf-16", "surrogatepass").decode("utf-16", "replace")
    elif start == "<":
        made = xml_parts(raw)
        if made:
            return [made[0]], made[1]
    elif re.search(r"(?i)insert\s+into|^copy\s[^\n]{3,300}\sfrom\s+stdin;", text, re.M):
        tables = sql_tables(text)
    if re.search(r"(?m)^\s*kind:\s*Secret\b", text):
        text += kube_secret(text)
    return [text + decoded_lines(text)], tables

def mail_parts(raw, ctx, depth):
    texts, tables = [], []
    letters = re.split(rb"(?m)^From [^\n]*\n", raw)[1:501] if raw[:5] == b"From " else [raw]
    for letter in letters:
        message = email.message_from_bytes(letter)
        try:
            texts.append(str(email.header.make_header(email.header.decode_header(str(message.get("Subject", ""))))))
        except (LookupError, ValueError):
            pass
        for part in list(message.walk())[:50]:
            if part.is_multipart():
                continue
            data = part.get_payload(decode=True) or b""
            kind = part.get_content_type()
            if part.get_content_maintype() == "text" and not part.get_filename():
                texts += parts_of(data, "x.html" if kind == "text/html" else "x.txt", ctx, depth + 1)[0] if data else []
            elif data and data[:4] in (b"PK\3\4", b"%PDF", b"\xd0\xcf\x11\xe0") or (part.get_filename() or "").lower().endswith((".txt", ".csv")):
                try:
                    more = parts_of(data, part.get_filename() or "", ctx, depth + 1)
                    texts, tables = texts + more[0], tables + more[1]
                except GiveUp:
                    SKIPPED["attachment"] += 1
    return texts, tables


# ---- what is in the text ----------------------------------------------------------------------------------------
# ---- people, their pay and what is said about them, in nine languages -----------------------------------------------
# These rules ask for a person first. Then for money together with a word of the pay family, or for judgements about work.
TITLES = set("""Interview Evaluation Internship Written Warning Record Meeting Offer Employment Reference Self Assessment Plan Improvement Performance Annual Appraisal Case Promotion Statement Commission Equity Award Notice Grant Settlement Agreement Severance
Parties Allegation Outcome Grade Weak Strong Point Points Role Lead Leader Engineer Analyst Driver Accountant Coordinator Director Head Chief Officer Assistant Consultant Developer Designer Technician Clerk Buyer Nurse Senior Junior Principal Sales Finance Marketing
Operations Warehouse Logistics Support Purchasing Production Quality Legal Research Development Engineering Product Project Customer Client Supplier Vendor Order Invoice Payment Total Amount Date Hourly Rate Rates Monthly Yearly Gross Net Base Bonus Salary Wage Wages
Pay Payroll Payslip Budget Cost Costs Revenue Currency Name Names Subject Status Note Notes Summary Topics Feedback Goals Action Follow Next Open Good Right Left North South East West Street Road City Country Bank Tax Social Security Insurance Pension Health Life
Data Center Central Cloud Network Windows Linux Office Microsoft Google Amazon Oracle Red Hat Git Hub Docker Python Java Visual Studio Active Directory Remote Desktop Best Practice Terms Conditions Privacy Rights Reserved Copyright License Version Release Change Log Read Stelle Techniker Technician Position Telefonat Call Threat Model Guide User Users Overview Introduction Getting Started Installation Setup Configuration Example Examples Usage Features Requirements Known Issues Security Source Code File Files Default Standard Common Public Private Local
Eigene Bewertung Gut Nicht Vielen Dank Freundliche Sehr Geehrte Damen Herren Guten Tag Betreff Anlage Datum Vertrag Abteilung Mitteilung Buenos Días Saludos Asunto Fecha Puntos Pontos Punti Points Forts Cordiali Saluti Met Vriendelijke Groet Geachte Beste Med Vänliga Hälsningar
Årligt Roczna Ocena Mocne Strony Avaliação Evaluación Entretien Valutazione Valutatore Avaliador Evaluador Plano Piano Your His Her Him She He New York San Los Santa United States Great Britain General Manager Team Works Council Human Resource Board Union Group
Senhora Senhor Señor Señora Signor Signora Pan Pani Herr Frau Mr Mrs Ms Dr Prof Sig Sir Madam January Januar Februar März April Mai Juni Juli August Oktober Dezember Janvier Février Mars Avril Juin Juillet Août Septembre Octobre Novembre Décembre Enero Febrero Marzo Mayo Junio
Julio Agosto Septiembre Octubre Noviembre Diciembre Gennaio Maggio Giugno Luglio Settembre Ottobre Dicembre""".split())
NAME_WORD = r"[A-ZÀ-ÝŁŚŻŹĆŃŐŰČŠŽ][a-zß-ÿąćęłńóśźżőűčšžěřů]+(?:['’\-][A-ZÀ-ÝŁŚŻŹĆ]?[a-zß-ÿąćęłńóśźżőűčšž]+)*"
FULL_NAME = re.compile(r"(?<![\w@./\-])(" + NAME_WORD + r"),? (?:[A-Z]\. ?|van |de |der |von |da |di |del |la |le |ten |zu ){0,3}(" + NAME_WORD + r")(?![\w@/])")
NOT_SUBJECT = re.compile(r"(?im)^[ \t>*\-|]*(?:reviewer|(?:reviewed|evaluated|tested|checked|rated|bewertet|geprüft|getestet|testé|évalué|evaluado|probado|avaliado|testado|valutato|provato|beoordeeld|getest|ocenił|sprawdził|testad|granskad) (?:by|von|par|por|da|door|av)|tester|appraiser|assessed by|author|written by|approved by|by|from|cc|to|sent|manager|line manager|supervisor|vorgesetzte[rn]?|führungskraft|beurteiler(?:in)?|von|an|autor(?:in)?|chef|évaluateur|évaluatrice|de|à|responsable|evaluador[a]?|jefe|para|avaliador[a]?|gestor[a]?|"
                         r"valutatore|valutatrice|da|a|oceniający|oceniająca|przełożon[ya]|od|do|beoordelaar|leidinggevende|van|aan|bedömare|från|till|signed|signature|unterschrift|contact|ansprechpartner(?:in)?)[ \t]*:[^\n]*$")
WORKER = re.compile(r"(?im)^[ \t#*\-|]*(?:employee|staff member|team member|worker|associate|appraisee|reviewee|intern|trainee|apprentice|mitarbeiter(?:in)?|mitarbeiter/(?:in|-in)|arbeitnehmer(?:in)?|praktikant(?:in)?|collaborateur|collaboratrice|salariée?|employée?|stagiaire|emplead[oa]|trabajador[a]?|colaborador[a]?|funcionári[oa]|estagiári[oa]|"
                    r"dipendente|collaborator[e]|collaboratrice|lavoratore|lavoratrice|tirocinante|medewerker|werknemer|stagiair[e]?|pracownik|pracownica|stażysta|medarbetare|anställd|praktikant)(?: name)?[ \t]*[:|][ \t|*]*(?=[^\W\d_])")

SUM = r"\d{1,3}(?:[.,'’ \u00a0\u202f]\d{3})+(?:[.,]\d{1,2})?|\d{3,7}(?:[.,]\d{1,2})?"
CASH = r"€|£|\$|₹|zł|kr\b|(?:euros?|eur|usd|gbp|chf|pln|sek|nok|dkk|czk|huf|inr|jpy|cad|aud|brl)\b"
MONEY_HERE = re.compile(r"(?i)(?:" + CASH + r")\s{0,2}(?:" + SUM + r"|\d{2,3} ?k\b)|(?<![\w.,/\-])(?:" + SUM + r"|\d{2,3} ?k)\s{0,2}(?:" + CASH + r")")
FIGURE = re.compile(r"(?<![\w.,/:\-])(?:" + SUM + r"|\d{2,3} ?[kK])(?![\w/:]|[.,\-]\d)")
HOURLY = re.compile(r"(?i)\d{1,3}(?:[.,]\d{1,2})?\s?(?:" + CASH + r")?\s?(?:/|per |pro |par |por |a |all'|na |i )\s?(?:h|hr|hour|std|stunde|heure|hora|ora|uur|u|godz\w*|h|tim\w*)\b")
PERIOD = re.compile(r"(?i)\b(?:per|a|each|every) (?:year|month|annum|hour)\b|\b(?:annually|monthly|yearly|p\.a\.)|\b(?:im|pro) (?:jahr|monat)\b|\bjährlich|\bmonatlich|\bpar (?:an|mois)\b|\bannuels?\b|\bmensuels?\b|\b(?:al|por) (?:año|mes)\b|\banuales\b|\bmensuales\b|\b(?:ao|por) (?:ano|mês)\b|\banua(?:l|is)\b|\bmensa(?:l|is)\b|\ball'anno\b|\bal mese\b|\bannu[ie]\b|"
                    r"\bper (?:jaar|maand)\b|\bjaarlijks|\bmaandelijks|\brocznie|\bmiesięcznie|\bper (?:år|månad)\b|\bom året\b|\bi månaden\b|\bårligen")
PAID = re.compile(r"(?i)(?<![^\W_])(?:salar(?:y|ies|io|ios|iale|i)|salaires?|salári(?:o|os)|sueldos?|wages?|pay|payroll|payout|auszahlung\w*|compensation|remunerat\w*|rémunérat\w*|remuneraci\w*|remuneraç\w*|retribuzion\w*|stipend\w*|\w{0,10}bonus\w*|commission|provision|allowances?|severance|stock units?|rsus?|stock options?|equity|"
                  r"\w{0,14}gehalt(?:s\w*)?|\w{0,14}gehälter|\w{0,14}lohn\w{0,14}|\w{0,14}löhne|vergütung\w*|abfindung\w*|\w{0,14}zulage\w*|\w{0,14}prämie\w*|paie|paye|primes?|indemnit\w*|nómina|prima|dietas|indemnizaci\w*|vencimentos?|ordenado|subsídio\w*|prémio|indenizaç\w*|paga|premio|indennità|liquidazione|"
                  r"\w{0,10}salaris(?:sen)?|\w{0,8}loon|retribuiç\w*|retribuci\w*|redditi|cola|cost of living|expat\w*|entsend\w*|\w{0,8}zuschuss|relocation|fte|\w{0,16}toeslag\w*|\w{0,14}vergoeding\w*|premie|wynagrodzeni\w*|pensj\w*|płac\w*|stawk\w*|premi[aęi]|dodat\w*|odpraw\w*|\w{0,8}lön(?:en|er|e\w*)?|\w{0,14}ersättning\w*|\w{0,14}tillägg\w*|avgångsvederlag|hourly|overtime|überstunden|raises?|gross|net|brutto|netto|bruto|neto|lordo|brut|hris|hr_pay|taxable|steuerpflichtig\w*|lohnsteuer\w*|imposable|loonheffing|(?:annual|yearly|staff|personnel|employee) costs?|jahreskosten|coûts? annuels?|costes? anual(?:es)?|custos? anua(?:l|is)|costi? annu[oi]|jaarkosten|koszty? roczn[ye]|årskostnad\w*)(?![^\W_])")
RAISED = re.compile(r"(?i)(?<![^\W_])(?:rais(?:e|es|ed|ing)|increas(?:e|es|ed)|adjustments?|proposal|proposed|comp|erhöh\w*|vorschlag\w*|anpassung\w*|augment\w*|proposition\w*|aument\w*|subida\w*|propuest\w*|propost\w*|verhog\w*|voorstel\w*|podwyż\w*|propozycj\w*|höj\w*|förslag\w*|hike\w*|increment\w*)(?![^\W_])")
MOVES = re.compile(r"(?i)\b(?:moves?|goes|rises?|raised|increased|set|bekommt|erhält|verdient|steigt|passe(?:ra)?|touche|gagne|pasa|cobra(?:rá)?|percibe|gana|passa|recebe|ganha|guadagna|percepisce|verdient|krijgt|gaat|ontvangt|zarabia|otrzym\w+|dostaje|przechodzi|får|tjänar|går|earns?|gets|makes|receives?|granted|awarded|accept(?:s|ed)?|wants|asks?|asked|expects|offer(?:s|ed)?|möchte|verlangt|fordert|demande|souhaite|pide|quiere|pede|quer|chiede|vuole|vraagt|wil|chce|oczekuje|vill|begär)\b")
OWN_PAY = re.compile(r"(?im)^[^\n]{0,24}(?<![^\W_])(?:salary|pay|gehalt|lohn|salaire|salario|sueldo|salário|ordenado|stipendio|salaris|loon|pensja|wynagrodzenie|lön|bonus)(?![^\W_])[^\n]{0,40}?(?:" + SUM + r"|\d{2,3} ?k)\b[^\n]{0,12}$")
OWN_GOAL = re.compile(r"(?i)(?<![^\W_])(?:after (?:the )?raise|target|goal|my (?:salary|pay|raise)|current(?:ly)?|now|next year|ask for|want|nach (?:der )?erhöhung|ziel|aktuell|mein \w*gehalt|après (?:l')?augmentation|objectif|actuel|mon salaire|tras (?:la )?subida|objetivo|actual|mi (?:sueldo|salario)|depois do aumento|meu (?:salário|ordenado)|atual|dopo (?:l')?aumento|obiettivo|attuale|"
                      r"mio stipendio|na (?:de )?verhoging|doel|huidig|mijn (?:salaris|loon)|po podwyżce|cel|obecnie|moja pensja|efter (?:löne)?höjning(?:en)?|mål|nuvarande|min lön)(?![^\W_])")
GENERAL_PAY = re.compile(r"(?i)\b(?:pay (?:scale|grade|band)s?|salary (?:band|range|grade)s?|wage (?:table|group)s?|collective agreement|tarif(?:vertrag|tabelle|gruppe)\w*|entgeltgruppe\w*|grille (?:de salaires|salariale)|convention collective|convenio colectivo|contratto collettivo|cao\b|per employee|average|median|for example|e\.g\.|example:|zum beispiel|beispiel:|par exemple|por ejemplo|headcount|openings?|budget)\b")

ASKING = re.compile(r"(?i)(?<![^\W_])(?:wants?|asks?(?: for)?|asked|(?:her|his|their|our) number|walk[ \-]?away|wunschgehalt|gehaltswunsch|up to|limit|now|today|forderung|\w{0,14}grenze|ahora|adesso|agora|nu|teraz|maintenant|jetzt|heute|expect(?:s|ed|ation\w*)?|currently|current|we (?:offer(?:ed)?|said)|our offer|offer|max(?:imum)?|counter ?offer|möchte|will|will haben|verlangt|fordert|aktuell|derzeit|angebot|\w{0,14}vorstellung|prétentions?(?: salariales?)?|demande|souhaite|offre|actuellement|pide|pretende|pretensi\w+|oferta|expectativa\w*|pede|atualmente|"
                    r"chiede|richiesta|offerta|attualmente|vraagt|wil|bod|huidig|oczekuje|oczekiwania(?: finansowe)?|propozycja|vill ha|begär|löneanspråk|bud|nuvarande)(?![^\W_])")
HIRING = re.compile(r"(?i)(?<![^\W_])(?:applicants?|candidates?|bewerb\w+|kandidat\w*|candidat(?:e|ure|a|o|ura)?|aspirante|candidat[oa]s?|kandydat\w*|sollicita\w+|sökande|colloquio|talk with|negotiat\w+|verhandlung\w*|gehaltsgespräch|négociation|negociaci\w+|negociaç\w+|trattativa|onderhandeling\w*|negocjacj\w+|förhandling\w*|recruiting|interview)(?![^\W_])")
EARNS = re.compile(r"(?i)\b(?:(?:what|how much)[^\n?]{0,40}\b(?:makes?|earns?|gets? paid|paid|salary)|verdien(?:st|t|en)|(?:gagnes?|touches?) (?:combien)?|combien[^\n?]{0,30}(?:gagne|touche)|(?:cuánto|cuanto)[^\n?]{0,30}(?:cobra|gana)|how much[^\n?]{0,30}\bget\b|quanto[^\n?]{0,30}(?:ganha|recebe|guadagn|prend)|hoeveel[^\n?]{0,30}verdien|ile[^\n?]{0,30}(?:zarabia|dosta)|(?:vad|hur mycket)[^\n?]{0,30}(?:tjänar|lön))\w*")
GOOD_SIDES = re.compile(r"(?im)^[ \t#*\-]*(?:strengths?|strong points?|good|stärken|points? forts?|puntos? fuertes?|fortalezas|pontos? fortes?|punti? di forza|sterke? (?:punten|kanten)|mocne strony|styrkor)\b[^\n:]{0,20}(?::|$)")
BAD_SIDES = re.compile(r"(?im)^[ \t#*\-]*(?:weak(?:nesses| points?)|areas? (?:for|of|to) \w+|to improve|schwächen|verbesserung\w*|entwicklungsfelder|points? (?:faibles?|à améliorer)|axes d'amélioration|(?:puntos?|áreas?) (?:débiles?|de mejora|a mejorar)|a mejorar|debilidades|(?:pontos?|áreas?) (?:fracos?|a melhorar|de melhoria)|a melhorar|(?:punti?|aree) (?:deboli?|di miglioramento)|da migliorare|(?:zwakke|verbeter)\w* ?(?:punten|kanten)?|(?:słabe strony|do poprawy|obszary do \w+)|svagheter|att (?:utveckla|förbättra))\b[^\n:]{0,20}(?::|$)")
FIRST_NAME = re.compile(r"\b(?:with|about|on|for|mit|über|von|avec|sur|con|sobre|com|met|over|med|om) (" + NAME_WORD + r")\b(?!:)|(?:^|[.!?,;] |\b(?:that|dass|que|che|dat|że|att) )(" + NAME_WORD + r")(?:'s)? (?=" + PEOPLE_VERB[:-1] + r"|does|never|always|often|misses|keeps|works|macht|kommt|arbeitet|fait|hace|ha\b|heeft|werkt|jest|ma\b|är|har)\b)")
IN_BAND = re.compile(r"(?i)\b(?:band|grade|level|stufe|gruppe|entgeltgruppe|échelon|banda|nivel|nível|livello|schaal|nivå)[ :\-]{0,2}[A-Z]{0,2} ?\d{1,2}[a-z]?\b")
I_EARN = re.compile(r"(?i)(?<![^\W_])(?:i (?:earn|make|am paid|get paid)|ich (?:verdiene|bekomme|kriege)|je (?:gagne|touche)|(?:yo )?(?:gano|cobro)|(?:eu )?ganho|(?:io )?guadagno|ik verdien|zarabiam|jag tjänar)(?![^\W_])[^\n\d]{0,30}")
PAY_ITSELF = re.compile(r"(?i)(?<![^\W_])(?:my raise|a raise|salary|pay rise|gehalt\w*|lohn|salaire|augmentation|sueldo|salario|salário|aumento|stipendio|salaris|opslag|pensj\w+|podwyżk\w+|lön|löneförhöjning)(?![^\W_])")
TAX_PAPER = re.compile(r"(?i)(?<![^\W_])(?:lohnsteuerbescheinigung|lohnausweis|(?:wage and |income )?tax (?:statement|certificate)|annual (?:earnings|pay) statement|w-?2|p60|p45|form 16|certificazione unica|jaaropgaa?ve?|jaaropgaaf|pit-?(?:11|37|40)|certificado de (?:retenciones|rendimentos)|(?:déclaration|attestation) (?:fiscale|de revenus|de salaire)|declaração de rendimentos|kontrolluppgift|inkomstuppgift)(?![^\W_])")
PAY_RANGE = re.compile(r"(?<![\w.,\-])\d{1,3}(?:[.,' ]?\d{3}|k)\s?(?:-|–|to|bis|à|a|tot|do|till)\s?\d{1,3}(?:[.,' ]?\d{3}|k)(?![\w.,\-]\d)")
BANDS = re.compile(r"(?i)(?<![^\W_])(?:bands?|grades?|levels?|ranges?|stufen?|\w{0,8}gruppen?|gehaltsb\w+|fourchettes?|échelons?|bandas?|nivel(?:es)?|níve(?:l|is)|fasc[ei]a?|livell[oi]|schal(?:en|a)|schaal|widełki|przedziały?|lönespann|nivå\w*)(?![^\W_])")
GOALS = re.compile(r"(?i)(?<![^\W_])(?:goals?|objectives?|targets?|ziele?|zielerreichung|erreichung|achievements?|achieved|objectifs?|atteinte|objetivos?|logro|obiettiv[oi]|raggiungimento|doel(?:en|stelling\w*)?|cele?|realizacja|mål|måluppfyllelse)(?![^\W_])")
CALIBRATED = re.compile(r"(?i)(?<![^\W_])(?:calibrat\w*|kalibr\w*|ratings?|bewertungsrunde|beurteilungsrunde|calibraci\w*|calibraç\w*|calibrazion\w*|talent review|oceny|oceny roczne)(?![^\W_])")

JUDGING = [re.compile(p) for p in (
    r"(?:meet|exceed|surpass|below|above|beyond|short of)\w*[^\n.]{0,24}expectation|(?:übertrifft|übertroffen|erfüllt|unter|über|hinter)\w*[^\n.]{0,24}erwartung|erwartung\w*[^\n.]{0,20}(?:erfüllt|übertroffen)|(?:dépass|répond|dessous|dessus|conforme)[^\n.]{0,24}attentes|(?:super|cumpl|debajo|encima|atende|cumpre|abaixo|acima)[^\n.]{0,24}expe[c]?tativas|"
    r"(?:super|soddisf|sotto|sopra|inferior)[^\n.]{0,24}(?:aspettative|attese)|(?:overtref|voldoe|onder|boven)[^\n.]{0,24}verwachting|(?:przekracza|spełnia|poniżej|powyżej)[^\n.]{0,24}oczekiwa|(?:överträff|uppfyll|under|över)[^\n.]{0,24}förvänt",
    r"(?:miss|meet|keep|late|slip|respect)[^\n.]{0,24}(?:deadline|due date)|deadlines?[^\n.]{0,16}(?:missed|slip|niet|gemist)|(?:termin|frist)[^\n.]{0,24}(?:versäum|verpass|eingehalten|\bhält\b)|(?:versäum|verpass|\bhält\b|reißt)[^\n.]{0,24}(?:termin|frist|deadline)|(?:respect|dépass|manqu|\brate)[^\n.]{0,24}(?:délais|échéances|dates limites)|(?:incumpl|cumpl|retras|falha|cumpre|perde)[^\n.]{0,24}(?:plazos|prazos)|"
    r"(?:rispett|manca|salta)[^\n.]{0,24}scadenze|(?:haalt|mist|halen)[^\n.]{0,24}(?:deadline|termijn)|(?:dotrzym|przekracza|spóźnia)[^\n.]{0,24}termin|(?:missar|håller|klarar)[^\n.]{0,24}(?:deadline|tidsfrist)",
    r"quality of (?:his |her |their |the )?work|work quality|\bcareless|\bsloppy|attention to detail|error-prone|arbeitsqualität|qualität (?:der|seiner|ihrer) arbeit|\bsorgfältig|nachlässig|gewissenhaft|qualité (?:du|de son|de) travail|rigoureu|négligent|calidad (?:del|de su) trabajo|descuidad|qualidade (?:do|de) (?:seu )?trabalho|qualità del (?:suo )?lavoro|\baccurat[oa]\b|trascurat|"
    r"kwaliteit van (?:het|zijn|haar) werk|nauwkeurig|slordig|jakość (?:jego |jej )?pracy|starann|niedbał|(?:arbetets |arbets)kvalitet|noggrann|slarvig",
    r"(?:need|requir|without)[^\n.]{0,24}(?:supervision|guidance|hand-?holding|being asked)|works? independently|self-?starter|\binitiative\b|proactive|(?:braucht|benötigt|ohne)[^\n.]{0,24}(?:führung|anleitung|aufsicht)|selbst(?:st)?ändig|eigeninitiative|(?:besoin|sans)[^\n.]{0,24}(?:supervision|encadrement|supervisé|encadré)|\bautonom[eia]?\b|autonomie|(?:necesita|requiere|sin)[^\n.]{0,24}supervisión|autónom|iniciativa|"
    r"(?:precisa|necessita|requer|sem)[^\n.]{0,24}(?:supervisão|acompanhamento)|autônom|(?:bisogno|richiede|necessita|senza)[^\n.]{0,24}(?:supervisione|guida|controllo)|iniziativa|(?:begeleiding|sturing|toezicht)[^\n.]{0,12}nodig|(?:nodig|zonder)[^\n.]{0,24}(?:begeleiding|sturing|toezicht)|zelfstandig|(?:wymaga|potrzebuje|bez)[^\n.]{0,24}nadzoru|samodzieln|inicjatyw|(?:behöver|kräver|utan)[^\n.]{0,24}(?:handledning|styrning|övervakning)|självständig",
    r"dismissive|\barrogant|\brude\b|abrasive|team ?player|\bcalm(?:ly)?\b|(?:good|poor|bad) attitude|hard to work with|difficult (?:customer|client)|abweisend|überheblich|unfreundlich|teamfähig|bleibt[^\n.]{0,30}ruhig|hilfsbereit|kollegial|schwierige\w* kunden|méprisant|hautain|esprit d'équipe|clients difficiles|despectiv|grosero|trabajo en equipo|clientes difíciles|desdenhos|espírito de equip|clientes difíceis|"
    r"sprezzant|scortes|spirito di squadra|clienti difficili|afwijzend|onbeleefd|teamspeler|behulpzaam|(?:lastige|moeilijke) klanten|lekceważ|aroganck|niegrzeczn|trudny\w* klient|avfärdande|nonchalant|otrevlig|lagspelare|hjälpsam|svåra kunder",
    r"(?:mentor|coach)\w*[^\n.]{0,24}(?:junior|colleague|team|new)|\b(?:un)?reliabl[ey]\b|dependable|leadership potential|ready for (?:the )?(?:next|senior|lead)|hard-?working|\b(?:un|de)?motivated|(?:under|over)-?perform|(?:high|low|strong|weak|top|poor) performer|zuverlässig|arbeitet[^\n.]{0,40}\bein\b|eingearbeitet|engagiert|(?:un)?motiviert|führungspotenzial|leistungsträger|überfordert|minderleist|"
    r"\bfiable|(?:dé)?motivé|impliqué|(?:accompagn|intègr|form)[^\n.]{0,24}(?:nouveaux|junior|collègue|recrue)|comprometid|(?:des)?motivad|(?:forma|integra|incorpora|acompaña)[^\n.]{0,24}(?:nuev|novos|compañer|colegas|personas)|fiável|confiável|empenhad|affidabil|(?:de)?motivat[oa]\b|(?:affianca|inserisc|forma)[^\n.]{0,24}(?:nuov|collegh)|(?:on)?betrouwbaar|(?:on)?gemotiveerd|(?:werkt|begeleidt)[^\n.]{0,24}(?:nieuw|collega)|"
    r"rzeteln|niezawodn|zmotywowan|zaangażowan|wdraża[^\n.]{0,16}now|(?:o)?pålitlig|(?:o)?motiverad|engagerad|(?:lär upp|introducerar|handleder)[^\n.]{0,24}(?:nya|koll)",
    r"delivered[^\n.]{0,40}(?:ahead of|on time|on schedule|late|under budget)|(?:ahead of|behind) schedule|f(?:ell|allen|alls) short|(?:excellent|outstanding|poor|weak|great|solid|disappointing) (?:work|job|results?|performance|year)|vor dem zeitplan|deutlich (?:nachgelassen|verbessert)|(?:hervorragend|ausgezeichnet|mangelhaft|schwach|stark)\w* (?:leistung|arbeit)|vollste[nr]? zufriedenheit|vollen zufriedenheit|jederzeit einwandfrei|"
    r"nettement (?:baissé|amélioré)|excellent travail|entière satisfaction|antes de (?:tiempo|plazo|lo previsto)|excelente trabaj?l?h?o|plena satisfa|antes do prazo|(?:baixou|melhorou|piorou|bajado|mejorado|empeorado) (?:claramente|muito|bastante|mucho)|in anticipo|(?:calata|migliorat\w|peggiorat\w) (?:nettamente|molto)|ottimo lavoro|piena soddisfazione|voor op schema|duidelijk (?:gedaald|verbeterd)|uitstekend werk|volle tevredenheid|"
    r"przed (?:terminem|czasem)|wyraźnie (?:spadła|popraw|pogorsz)|świetna praca|pełnego zadowolenia|före (?:tidplan|schema|utsatt)|(?:sjunkit|förbättrats|försämrats) tydligt|utmärkt (?:arbete|jobb)|full belåtenhet",
    r"(?:meet|met|miss|reach|exceed|cumpri|cumpli|atteint|raggiun|gehaald|osiągn|nådde|erreicht|verfehlt)\w*[^\n.]{0,24}(?:goals?\b|targets?\b|objectives?|objetivos|objectifs|obiettivi|ziele?n?\b|doelen|doelstelling|cele\b|celów|målen?\b)",
    r"(?:not |never |would |should )(?:be )?promoted?\b|promote (?:him|her|them)|does(?: not|n't) (?:answer|listen|cooperate)|befördern|promouvoir|ascender|promover|promuovere|bevorderen|awansować|befordra",
    r"needs? more (?:experience|time|practice)|not (?:yet )?ready|(?:noch )?nicht (?:bereit|so weit)|mehr (?:erfahrung|übung)|pas (?:encore )?prête?|manque d'expérience|no está list[oa]|falta de (?:experiencia|experiência|iniciativa|motivación|motivação)|não está pront[oa]|non (?:è )?(?:ancora )?pront[oa]|nog niet (?:klaar|zover)|meer ervaring|nie jest (?:jeszcze )?gotow|więcej doświadczenia|inte (?:redo|mogen)|mer erfarenhet",
    r"complaints? (?:by|from|about|against)|grievance|bullying|harass|shout(?:ing|ed|s)|aggressive|beschwerde (?:von|über|gegen)|mobbing|plainte (?:de|contre)|queja (?:de|contra)|queixa|reclamo (?:di|contro)|klacht (?:van|over)|skarga na|klagomål|(?:often|always|repeatedly|never|constantly|again) (?:too )?(?:late|absent|on time)|does(?: not|n't) (?:deliver|follow)|(?:has|needs) to change|(?:oft|ständig|immer|wieder|kommt) zu spät|souvent (?:en retard|absent)|llega tarde|a menudo tarde|atrasos (?:frequentes|constantes)|spesso (?:in ritardo|assente)|vaak te laat|często (?:się )?spóźni|(?:ofta|alltid) (?:sen\b|försenad)|kommer (?:ofta )?(?:för )?sent|unexcused|absent without|late for work|misconduct|insubordinat|your conduct|(?:his|her|their) (?:conduct|behaviou?r)\b|unentschuldigt|pflichtverletzung|fehlverhalten|absences? injustifiée|votre comportement|faltas? injustificad|su conducta|seu comportamento|assenz\w+ ingiustificat|suo comportamento|ongeoorloofd afwezig|uw gedrag|nieusprawiedliwion|pana zachowanie|ogiltig frånvaro|ditt uppträdande",
)]
ABOUT_WORK = re.compile(  # titles of papers that judge somebody
    r"(?<![^\W_])(?:exit (?:interview|talk)|austrittsgespräch|entretien de départ|entrevista de salida|(?:internship|probation|trainee) (?:evaluation|review|assessment|report)|probezeit\w*|période d'essai|periodo de prueba|periodo di prova|proeftijd\w*|okres próbny|provanställning|1:1|1on1|one[ \-]on[ \-]one|(?:written|formal|final|first) warning|abmahnung|avertissement|amonestación|advertência|ammonizione|lettera di richiamo|"
    r"(?:schriftelijke )?waarschuwing|upomnienie|nagana|(?:skriftlig )?varning|erinran|disciplinary|arbeitszeugnis|zwischenzeugnis|(?:employment|job|character) reference|certificat de travail|lettre de recommandation|carta de recomendación|carta de recomendação|lettera di referenze|getuigschrift|referencje|świadectwo pracy|tjänstgöringsintyg|arbetsintyg|"
    r"promotion (?:case|proposal|recommendation|nomination)|(?:recommend|nominate)\w*[^\n]{0,40}(?:promotion|senior|lead)|beförderung\w*|promotion interne|promoción|promoção|promozione|bevordering|awans|befordran|improvement plan|plan d'amélioration|succession|nachfolge\w*|successor|360|(?:peer|upward) (?:feedback|review)|feedback (?:on|for|about|zu|über|sur|sobre|su|over|o|om)|zielvereinbarung|goal agreement|objective setting|"
    r"nine[ \-]box|9[ \-]box|potential|calibration|kalibrierung|talent|high potentials?|low performers?|minderleister|restructuring|umstrukturierung|(?:shortlist|list) for|performance|leistung\w*|hr (?:view|case|note|file)|personalakte|personalgespräch|mitarbeitergespräch|(?:my|team) notes|notizen|leaver|rehire|coaching|kudos|praise|lob|fallakte|grievance|beschwerde)(?![^\W_])")
SELF = re.compile(r"(?i)(?<![^\W_])(?:self[ \-]?(?:assessment|evaluation|review|appraisal)|selbst(?:einschätzung|beurteilung|bewertung)|auto-?[ée]valuation|autoevaluación|autoavaliação|autovalutazione|zelf(?:evaluatie|beoordeling)|samoocena|själv(?:utvärdering|skattning|bedömning))(?![^\W_])")
MY_WORK = re.compile(r"(?i)\b(?:i (?:\w+ )?(?:trained|delivered|was|did|led|finished|missed|learned|improved|helped|struggled|have|am|need|want|should|could)|my (?:own )?(?:rating|work|goals?|strengths?)|went well|fell short|ich (?:habe|war|bin|konnte|möchte|brauche)|meine|j'ai|je (?:suis|n'ai|dois)|mon travail|he (?:\w+ado|\w+ido)|mi trabajo|(?:eu )?(?:entreguei|treinei|fiz|formei)|meu trabalho|ho \w+[aiu]to|il mio lavoro|"
                     r"ik (?:heb|ben|was|kan)|mijn werk|(?:\w+łem|\w+łam)|moja praca|jag (?:har|var|är|kan)|mitt arbete|honestly|ehrlich)\b")
ABOUT_THING = re.compile(r"(?i)\b(?:software|apps?|application|tool|product|plugin|library|framework|browser|licen[sc]es?|user interface|ui|ux|features?|updates?|versions?|v?\d+\.\d+\.\d+|release|battery|laptop|keyboard|device|price|pricing|subscription|cloud|api|database|db|reads|writes|docs|documentation|latency|throughput|uptime|setup|integrations?|server|vendor|supplier|service level|pull request|merge|commit|refactor\w*|unit tests?|lgtm|nit|lieferant\w*|produkt\w*|preis|anbieter|logiciel|fournisseur|producto|proveedor|"
                         r"produto|fornecedor|prodotto|fornitore|leverancier|oprogramowanie|dostawca|programvara|leverantör)\b")
TRADE = re.compile(r"(?i)(?<![^\W_])(?:customers?|clients?|orders?|invoices?|quotes?|quotation|shipping|purchase|kunden?|bestellung\w*|rechnung\w*|angebot|commandes?|factures?|devis|clientes?|pedidos?|facturas?|faturas?|ordin[ei]|fatture?|preventivo|klant\w*|bestelling\w*|facturen|offerte|klien\w*|zamówieni\w*|faktur\w*|kund(?:er)?|beställning\w*|expenses?|spesen|reisekosten|travel|donations?|rent|miete)(?![^\W_])")
COURSE = re.compile(r"(?i)\b(?:training|course|quiz|exam|lesson|kurs|schulung|prüfung|formation|curso|examen|formação|corso|esame|cursus|opleiding|szkoleni\w*|egzamin|utbildning|certificat\w*|audit|game|league|tournament|spiel\w*|match)\b")
FOR_ALL = re.compile(r"(?i)\b(?:polic(?:y|ies)|guide(?:lines?)?|template|how to|faq|leitfaden|richtlinie|vorlage|anleitung|modèle|plantilla|guía|modelo|guida|handleiding|sjabloon|szablon|instrukcja|mall|riktlinje\w*|all employees|every employee|each employee|we are hiring|job (?:opening|description|advert)|stellenanzeige|survey|umfrage)\b")
INVENTED = re.compile(r"(?i)(?:^|[^a-z])(?:fixtures?|mock(?:s|ed|data)?|dummy|fake|sample|samples|testdata|test[_\-]?(?:data|users?|accounts?|employees?|set)|faker)(?:[^a-z]|$)")
TEST_NAME = re.compile(r"(?i)(?:^|[^a-z])(?:tests?|spec|example|stub|beispiel|seed(?:s|ers?)?|demo(?:data)?|factory|factories)(?:[^a-z]|$)")
SAMPLE_DATA = re.compile(r"(?i)@(?:example|test|localhost|acme)\b|\b(?:john|jane|joe|janet) (?:doe|smith|q\.? public)|(?:max|erika) muster\w*|mustermann|juan p[ée]rez|mario rossi|jean dupont|jan (?:kowalski|jansen)|foo ?bar|lorem ipsum|\btest ?(?:user|person|employee)?[_\- ]?\d{1,3}\b|\buser[_\-]?\d{1,3}\b|(?:ada lovelace|grace hopper|alan turing)|(?:alice|bob|carol) \w+|jane roe|\btest ?person|\b\w+ tester\b|\b(?:alice|bob)\b[^\n]{0,60}(?:\n[^\n]{0,200}){0,4}\b(?:alice|bob|carol|charlie)\b|secret123|password123|hunter2|letmein")


GRADED = re.compile(r"(?<![^\W_])(?:scores?|grades?|bewertung|omdöme|ocena|giudizio|oordeel|classificação|calificación)(?![^\W_])")


SEASON = re.compile(r"(?i)^(?:spring|summer|autumn|fall|winter|frühling|fruehling|frühjahr|sommer|herbst|printemps|été|ete|automne|hiver|primavera|verano|otoño|otono|invierno|verão|verao|outono|inverno|estate|autunno|lente|zomer|herfst|wiosna|lato|jesień|jesien|zima|vår|var|höst|host|vinter|january|february|march|april|may|june|july|"
                    r"august|september|october|november|december|januar|februar|märz|juni|juli|oktober|dezember|welcome|willkommen|bienvenue|bienvenido|benvenuto|welkom|company)[@#_\-.]?(?:19|20)?\d\d[!?*#$.+]{0,3}$")
SYLLABLES = re.compile(r"^[a-z]{3,12}(?:[\-_.][a-z]{3,12}){1,5}[\-_.]?\d{1,4}[!?*#$]?$")
SECRET_WORD = r"(?:pass ?wor[dt]|passwd|passphrase|passcode|pwd|pw|kennwort|passwort|mot de passe|mdp|contraseñ?n?a|clave|palavra[\- ]passe|senha|wachtwoord|hasł[oa]|lösenord(?:et)?|parola d'ordine|parola)"
ASKED_AND_TOLD = re.compile(r"(?im)(?<![^\W_])" + SECRET_WORD + r"\s?\?+\s{1,3}(\S{8,64})\s*$")
TOLD = re.compile(r"(?i)(?<![^\W_])" + SECRET_WORD + r"(?![^\W_])[^\n:=]{0,48}?\s?(?:\b(?:is|ist|lautet|est|es|är|jest|now|still)\b|(?<=[ąćęłńóśźża-z] )to\b(?=[^\n]*(?:nie|proszę|hasł))|\bé\b|\bè\b|[:=]|->|→)[ \t]{1,3}[\"'`“„«]?([^\s\"'`”“»<>]{8,64})")
LOGIN_THEN = re.compile(r"(?i)\b(?:log ?in|user(?:name)?|account|benutzer|anmeldung|konto|identifiant|utilisateur|connexion|accesso|utente|usuario|usuário|inloggen|gebruiker|użytkownik|logowanie|zaloguj|användare|logga in)\b[^\n]{1,48}?[ \t,;](?:" + SECRET_WORD + r")[ \t]+[\"'`]?([^\s\"'`<>]{6,64})")
SERVICE = re.compile(r"(?i)(?<![^\W_])(?:router|switch|firewall|nas|vpn|s?ftp|ssh|server|printer|drucker|imprimante|impresora|stampante|wi-?fi|wlan|admin\w*|panel|portal|database|datenbank|db|erp|crm|mail\w*|webmail|backup|shop|webshop|website|cms|wiki|jira|gitlab|git|jenkins|camera|video|alarm|clock|time clock|intranet|root|account|domain|hosting|cloud|cluster|proxy|monitoring|phone|telefon\w*|scanner|bank\w*|paypal|amazon|google|github|office)(?![^\W_])")
SERVICE_LINE = re.compile(r"(?m)^[ \t\-*•\d.)]{0,6}([^\W\d_][\w /&.\-]{1,40}?)(?:\s[\-–]\s\w{1,12})?\s*(?:\.{3,}|:|=|->|=>|→|\||\t| - | – )\s*(?:[\w.@\-]{2,40}\s*(?:/|\||,)\s*)?([^\s/|,()<>]{8,64})(?:\s+\([^)\n]{2,60}\)|\s+#[^\n]*)?[ \t]*$")
HOST_LOGIN = re.compile(r"(?m)^[ \t]*(?=\S*[a-z])[\w.\-]{3,40}[ \t]+(?:root|admin\w*|administrator|sa|postgres|oracle|ubuntu|pi|service)[ \t]+(\S{8,64})[ \t]*$")
THREE_LINES = re.compile(r"(?m)^([^\n]{3,60})\n[ \t]*[a-zA-Z][\w.\-@]{2,40}[ \t]*\n[ \t]*(\S{8,64})[ \t]*$")
DOOR = r"(?:porta|drzwi\w*|sejf\w*|alarm\w*|dörr\w*|kassaskåp\w*|deur|kluis|cassaforte|cofre|caja fuerte|puerta|porte|coffre|tür|tresor|bram\w*|cancello|garage|portão|allarme|door|gate|safe)"
DOOR_CODE = re.compile(r"(?i)\b(?:codice|kod|código|codigo|code|combinación|combinazione|kombination|pin(?:kod|code)?)\b[^\n\d]{0,24}\b" + DOOR + r"\b[^\n\d]{0,16}(?<!\d)(\d{4,8})(?!\d)|\b" + DOOR + r"\b[^\n\d]{0,16}\b(?:codice|kod|código|codigo|code|pin)\b[^\n\d]{0,10}(\d{4,8})(?!\d)")
LOGIN_CARD = re.compile(r"(?m)^[ \t]*https?://[^\s]{4,200}[ \t]*\n[ \t]*[\w.+\-]+(?:@[\w.\-]+)?[ \t]*\n[ \t]*(\S{8,64})[ \t]*$")
WIRELESS = re.compile(r"(?i)(?<![^\W_])(?:wi-?fi|wlan|ssid|wpa\d?|guest[ _\-]?(?:net\w*|wifi)?|gäste\w*|gast\w*|hotspot|wireless|réseau|invitad\w*|ospiti|gość|gości|gäst\w*)(?![^\W_])")
WIRELESS_KEY = re.compile(r"(?im)^[^\n]{0,60}?(?:key|pass\w*|pw|psk|ask\w*|code|schlüssel|kennwort|clé|clave|chiave|chave|sleutel|klucz|nyckel)\b[^\n:=>→]{0,24}(?:->|=>|→|:|=)\s*(\S{8,63})\s*$")
PUBLIC_ID = re.compile(r"^pk_(?:live|test)_\w+$|^\d{6,}-[a-z0-9]{20,40}(?:\.apps[\w.]*)?$|\.apps\.googleusercontent\.com$|^[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$")
ID_NAME = re.compile(r"(?i)(?:^|[_\-.])(?:id|clientid|appid|tenantid|uuid|guid|issuer|audience|aud|scope|authority|realm|client)$|(?:client|app|tenant|project)[_\-]?id$")
BLOB_LINE = re.compile(r"^[A-Za-z0-9+/]{40,}={0,2}$")


def typed_by_people(value):
    """A value of the kind that people make up: `Herbst2026?`, `kettle-lantern-drift-42`, or random letters that are no words."""
    value = value.rstrip(",.;")
    if judge(value, False, False) not in (LOOK, LIKELY) or NO_VALUE.search(value) or HEX.match(value) or PUBLIC_ID.search(value):
        return False
    if SEASON.match(value) or SYLLABLES.match(value):
        return True
    return bool(len(value) >= 8 and re.search(r"[^\W\d_]{2}", value) and (re.search(r"\d", value) or classes(value) >= 2 and not re.match(r"^(?:[A-Z]?[a-z]+[\-_.]?)(?:[A-Z][a-z]+[\-_.]?)*$", value)) and not re.match(r"(?i)^(?:v|ver|version|rev|build|q|kw|room|raum|ticket|inc|req|chg)[\-_.]?\d+", value))


def logins_in_words(text, ctx):
    """Logins that people tell each other or note for themselves, in the forms that the other rules do not know."""
    if len(text) > 200000:
        return
    general = bool(FOR_ALL.search(text[:2000]))
    for how, pattern in (("answer to a question for a password", ASKED_AND_TOLD), ("password in a sentence", TOLD), ("password behind a login", LOGIN_THEN)):
        for match in itertools.islice(pattern.finditer(text), 40):
            value = match.group(1).rstrip(",.;)")
            if typed_by_people(value) and (re.search(r"\d", value) or classes(value) >= 3):
                yield "password", how, LOOK if general else LIKELY, value
    for match in itertools.islice(PAIR.finditer(text), 200):
        if ADMIN.match(match.group(1)) and not NOT_PAIR.search(match.group(2)) and typed_by_people(match.group(2)):
            yield "password", "user and password side by side", LIKELY, match.group(2)
    for match in itertools.islice(LOGIN_CARD.finditer(text), 40):
        if typed_by_people(match.group(1)):
            yield "password", "address, user and password line by line", LIKELY, match.group(1)
    for match in itertools.islice(HOST_LOGIN.finditer(text), 40):
        if typed_by_people(match.group(1)) and classes(match.group(1)) >= 3:
            yield "password", "host, user and password in one line", LIKELY, match.group(1)
    for match in itertools.islice(THREE_LINES.finditer(text), 40):
        if (SERVICE.search(match.group(1)) or LOGIN_NEAR.search(match.group(1))) and typed_by_people(match.group(2)) and classes(match.group(2)) >= 2:
            yield "password", "service, user and password line by line", LIKELY, match.group(2)
    for match in itertools.islice(DOOR_CODE.finditer(text), 20):
        yield "password", "code of a door, card or device", LOOK if general else LIKELY, match.group(1) or match.group(2)
    if WIRELESS.search(text[:4000]) or WIRELESS.search(" ".join(NAME_PARTS.findall(ctx["rel"].rsplit("/", 1)[-1]))):
        for match in itertools.islice(itertools.chain(WIRELESS_KEY.finditer(text), re.finditer(r"(?m)^[ \t]*[\w .\-]{2,32} / (\S{8,63})[ \t]*$", text)), 40):
            if typed_by_people(match.group(1)):
                yield "password", "key of a wireless network", LOOK if general else LIKELY, match.group(1)
    lines = [m for m in itertools.islice(SERVICE_LINE.finditer(text), 300)]
    good = [m for m in lines if SERVICE.search(m.group(1)) and typed_by_people(m.group(2)) and not re.search(r"^\w+\.\w+|\.\w{2,4}$", m.group(2))]
    if len(good) >= 3 and len(good) >= 0.6 * len(lines) and len({m.group(2) for m in good}) * 2 > len(good) and sum(classes(m.group(2)) >= 2 for m in good) >= 3:
        yield "password list", "services with a password each", LIKELY if not general else LOOK, "\n".join(m.group(2) for m in good[:50]), len(good)


def is_sample(text, ctx):
    """Data that somebody made up for a test: the name of the file says so, or names and addresses that everybody uses for it."""
    place = ctx["rel"].split("/", 1)[-1]
    if INVENTED.search(place):
        return True
    if TEST_NAME.search(place):  # round amounts, one like the other, or people numbered from one
        amounts = [worth(m.group(0)) for m in itertools.islice(re.finditer(r"(?<![\w.,\-/])\d{4,6}(?:\.0+)?(?![\w\-/]|\.\d)", text[:20000]), 60)]
        amounts = [a for a in amounts if not 1990 <= a <= 2040]
        if len(amounts) >= 3 and all(a % 500 == 0 for a in amounts) or re.search(r"(?m)^\W{0,3}1[,;\t].*\n\W{0,3}2[,;\t].*\n\W{0,3}3[,;\t]", text[:4000]):
            return True
    hits = len(SAMPLE_DATA.findall(text[:20000]))
    return hits >= 1 and bool(TEST_NAME.search(place)) or hits >= 4 and hits * 4 >= text.count("\n", 0, 20000) and not re.search(r"(?i)@(?!example\b|test\b|localhost\b|acme\b)[\w\-]+\.\w", text[:20000])


def is_person(match):
    words = re.split(r"[ ,'’]+", match.group(0))
    return not any(w in TITLES or w in NOT_A_NAME for w in words) and not NOUN.search(words[-1]) and not re.search(r"(?:[a-z]ung|heit|keit|schaft|tion|sion|liste)$", words[0])


def people_in(text, most=400):
    """First and last names in the order in which they stand, without titles and firms."""
    out, match = [], FULL_NAME.search(text)
    while match and most:
        most, after = most - 1, match.end()
        if is_person(match):
            if not FIRM.match(text[match.end():match.end() + 24].strip().split(" ")[0].split("\n")[0].strip(",.;)")):
                out.append((match.start(), match.end(), match.group(0)))
        else:
            after = match.start(2)  # `Dear Anna Birkholm`: the name starts one word later
        match = FULL_NAME.search(text, after)
    return out


def about_a_thing(text, low):
    """A review of software or of a supplier uses the same words as an appraisal. The person in it is the one who wrote it."""
    if WORKER.search(text[:4000]):
        return False
    top = next((x for x in text.split("\n") if x.strip()), "")
    if (ABOUT_THING.search(top) or re.search(r"(?i)\b(?:system|platform|programm?|module?|website|hardware|printer|monitor|machine|maschine|anlage|système|sistema|systeem|course|training|seminar|workshop|kurs|schulung|formation|curso|corso|cursus|szkoleni\w*|utbildning)\b", top)) and not people_in(top, 5):
        return True
    return len({m.group(0) for m in ABOUT_THING.finditer(low[:8000])}) >= 2 or bool(re.search(r"(?m)^[ \t#*\-]*(?:product|software|application|tool|system|supplier|vendor|produkt|anwendung|lieferant|logiciel|produit|fournisseur|producto|proveedor|produto|prodotto|fornitore|leverancier|dostawca|leverantör)\b[^\n:]{0,20}:|\b(?:the|this|die|diese|das|dieses|le|la|cette|ce|el|esta|este|il|het|de|deze) (?:applications?|software|tool|app|product|device|anwendung|programm|werkzeug|produkt|gerät|logiciel|outil|produit|aplicación|herramienta|programa|applicazione|strumento|applicatie)\b", low[:4000]))


def judgements(low):
    return [n for n, pattern in enumerate(JUDGING) if pattern.search(low)]


def worth(text):
    """The number in an amount: `39.209`, `125 077`, `1300.95`, `124k`."""
    figure = re.search(r"\d[\d.,'’ \u00a0\u202f]*", text)
    if not figure:
        return 0.0
    figure = re.sub(r"[ '’\u00a0\u202f]", "", figure.group(0)).rstrip(".,")
    figure = re.sub(r"[.,](?=\d{3}(?:\D|$))", "", figure).replace(",", ".")
    try:
        return float(figure) * (1000 if re.search(r"\d ?[kK]\b", text) else 1)
    except ValueError:
        return 0.0


def apart(line):
    """A line of a table with its fields set apart, so that `81200,84000` is two amounts and `81,200` stays one."""
    return re.sub(r"[;|\t]|,(?=\S)(?!\d{3}(?!\d))|(?<=\d{4}),(?=\d)", " ; ", line)


ADDRESSED = re.compile(r"(?:\b(?:Dear|Liebe[rs]?|Sehr geehrte[rn]?|Hallo|Hi|Cher|Chère|Car[oa]|Gentile|Egregio|Estimad[oa]|Querid[oa]|Prezad[oa]|Exm[oa]|Beste|Geachte|Szanown[ya]|Drog[ia]|Hej|Bästa)\b\.?[ \t]+)?(?:\b(?:Mr|Ms|Mrs|Dr|Herrn?|Frau|Madame|Monsieur|Mme|M|Sr|Sra|Señora?|Signora?|Sig|Dott|Senhora?|Mevrouw|Meneer|Heer|Pani?|Panie|Fru)\b\.?[ \t]+)(" + NAME_WORD + r")")


def addressed(text):
    """`Lieber Herr Ackermann`: one name is enough behind a title."""
    return any(m.group(1) not in TITLES and m.group(1) not in NOT_A_NAME for m in itertools.islice(ADDRESSED.finditer(text), 20))


def pay_told(text, low, ctx, people):
    """Pay without the word: what an applicant asks for, what colleagues tell each other in a chat, a tax paper, names beside a range."""
    title = "\n".join([x for x in text[:3000].split("\n") if x.strip()][:3]) + " " + " ".join(NAME_PARTS.findall(ctx["rel"].rsplit("/", 1)[-1]))
    if TRADE.search(title) and not HIRING.search(title) or len(text) > 20000:
        return
    if TAX_PAPER.search(title) and (people or WORKER.search(text[:4000])) and sum(1 for m in FIGURE.finditer(text[:6000]) if worth(m.group(0)) >= 300 and not re.match(r"(?:19|20)\d\d$", m.group(0))) >= 2:
        yield "pay data of one person", "tax paper of an employee", LIKELY, "", 1
    alone = people and people[0][0] < 60 and len({p[2] for p in people}) == 1 and len(text) < 1500 and not TRADE.search(text) and not GENERAL_PAY.search(text)
    if people and (HIRING.search(title) or alone) and not re.search(r"(?i)\bwe are hiring|\bwir suchen|\bapply\b", text):
        asked = [m for m in ASKING.finditer(text[:6000]) if any(1000 <= worth(f.group(0)) <= 1e6 and not re.match(r"(?:19|20)\d\d$", f.group(0)) for f in FIGURE.finditer(text[m.end():m.end() + 60].split("\n")[0]))]
        if len({m.start() for m in asked}) >= 2 or asked and HIRING.search(title) and (MONEY_HERE.search(text) or re.search(r"\d ?k\b", text) or PAID.search(low)):
            yield "pay data of one person", "what somebody asks for or is offered", LIKELY, "", 1
    for match in itertools.islice(I_EARN.finditer(text), 20):
        found = FIGURE.match(text, match.end())
        after = text[found.end():found.end() + 24] if found else ""
        if found and 1000 <= worth(found.group(0)) <= 1e6 and (found.group(0)[-1] in "kK" or re.match(r"(?i)\s?(?:" + CASH + r")", after) or PERIOD.search(after)):
            yield "pay data of one person", "somebody writes down the own pay", LIKELY, "", 1
            break
    chat = re.search(r"(?m)^\W?\[?\d[\d./:, \-]{3,22}\]?\s?(?:[^\n:]{2,40}: |<[\w.\- ]{2,40}> )|^(?:user|from|sender|author)\w*: |^[ \t]*\"(?:user|from|sender|author)\w*\"[ \t]*:|^[^\n\d]{3,40}[ \t]{2,}\d{1,2}:\d\d[ \t]*$", text) or len(re.findall(r"(?m)^[A-ZÀ-Ý][\w'’\-]{1,20}(?: [A-ZÀ-Ý][\w'’\-]+)?: \S", text)) >= 3
    ask = EARNS.search(text) or PAY_ITSELF.search(text) if chat else None
    if ask:
        answer = text[ask.end():ask.end() + 400]
        if any(1000 <= worth(f.group(0)) <= 1e6 and not re.match(r"(?:19|20)\d\d$", f.group(0)) for f in FIGURE.finditer(answer)):
            yield "pay data of one person", "colleagues talk about their pay", LIKELY, "", 1
    if BANDS.search(text[:3000]):
        beside = {people_in(line, 3)[0][2] for line in text[:30000].split("\n")[:600] if len(line) < 400 and PAY_RANGE.search(apart(line)) and people_in(line, 3)}
        if re.search(r"(?i)\bmin\w*\W[^\n]{0,20}?max|\bvon\W[^\n]{0,10}\bbis\b", title.replace("_", " ")):
            beside |= {people_in(line, 3)[0][2] for line in text[:30000].split("\n")[:600] if len(line) < 400 and people_in(line, 3) and sum(1 for f in FIGURE.finditer(apart(line)) if worth(f.group(0)) >= 1000) >= 2}
        if len(beside) >= 2 and (len(beside) >= 3 or PAID.search(low)):
            yield "pay list", "names beside a pay range", LIKELY, "", len(beside)
        ranked = {people_in(line, 3)[0][2] for line in text[:30000].split("\n")[:600] if len(line) < 200 and IN_BAND.search(line) and people_in(line, 3)
                  and any(1000 <= worth(f.group(0)) <= 1e6 and re.match(r"(?i)\s?(?:" + CASH + r")", line[f.end():]) for f in FIGURE.finditer(line))}
        if len(ranked) >= 3 and not TRADE.search(title):
            yield "pay list", "names with a pay band and an amount", LIKELY, "", len(ranked)


def pay_of_people(text, low, ctx):
    """A person by name, an amount, and a word of the pay family in the same line, in the line above or in the title."""
    name_words = " ".join(NAME_PARTS.findall(ctx["rel"].rsplit("/", 1)[-1])).lower()
    named = ctx["name_pay"] or bool(PAID.search(name_words))
    if not named and not PAID.search(low) and not RAISED.search(low):
        return
    general = bool(FOR_ALL.search(low[:3000])) or bool(TEMPLATE.search(text[:3000]))
    lines = text[:30000].split("\n")
    title = " ".join([x for x in lines[:12] if x.strip()][:3])
    if TRADE.search(title) and not named and not re.search(r"(?i)salar|gehalt|payroll|lohn|salaire|sueldo|commission|provision", title):
        return
    about_pay = named or bool(PAID.search(title))
    raised = bool(RAISED.search(title)) or bool(RAISED.search(name_words))
    rows, moved, hourly, one = set(), set(), set(), 0
    for number, line in enumerate(lines[:1500]):
        if not 8 <= len(line) <= 600 or not re.search(r"\d", line):
            continue
        found = people_in(line, 6)
        if not found:
            continue
        rest = apart(line[:found[0][0]] + " " + line[found[0][1]:])
        cash, figures = MONEY_HERE.search(rest), [m.group(0) for m in FIGURE.finditer(rest)]
        big = [f for f in figures if 300 <= worth(f) <= 2e6 and not re.match(r"^(?:19|20)\d\d$", f)]
        said = PAID.search(rest)
        steps = re.search(r"\d ?k?\s*(?:[A-Z]{3}|[€£$]|zł|kr)?\s*(?:->|=>|→|➜|»)\s*(?:[A-Z]{3} ?|[€£$])?\d", rest)
        if steps and len(big) >= 2 and (about_pay or raised or said or RAISED.search(low)):
            moved.add(found[0][2])
        elif HOURLY.search(rest) and (about_pay or said):
            hourly.add(found[0][2])
        elif (cash and worth(cash.group(0)) >= 300 or big) and (said or about_pay or RAISED.search(rest)):
            if len(line) < 200:
                rows.add(found[0][2])
            if not general and not GENERAL_PAY.search(line) and RAISED.search(rest) and re.search(r"(?i)\b(?:to|by|of|auf|um|von|à|de|a|en|di|op|naar|met|do|o|till|med|på)\s(?:[A-Z]{3} ?|[€£$] ?)?\d", rest):
                one += 1
            elif cash and not general and not GENERAL_PAY.search(line) and (said and (MOVES.search(rest) or PERIOD.search(rest)) or MOVES.search(rest) and PERIOD.search(rest)):
                one += 1
        elif cash and worth(cash.group(0)) >= 300 and MOVES.search(rest) and PERIOD.search(rest):
            one += 1
    if len(moved) >= 2 or len(hourly) >= 3:
        yield "pay list", "names with an old and a new amount" if len(moved) >= 2 else "names with hourly rates", LOOK if general else LIKELY, "", max(len(moved), len(hourly))
    elif len(rows) >= 3 and not ABOUT_THING.search(title):
        yield "pay list", "names with amounts beside words for pay", LOOK if general else LIKELY, "", len(rows)
    elif one:
        yield "pay data of one person", "a name and an amount in one sentence", LIKELY, "", one
    if len(text) > 12000 or general:
        return
    people = people_in(NOT_SUBJECT.sub("", text[:4000]), 40)
    worker = WORKER.search(text[:4000])
    near = 0
    for match in itertools.islice(PAID.finditer(low), 80):
        cash = MONEY_HERE.search(text[match.end():match.end() + 90].split("\n\n")[0]) or MONEY_HERE.search(text[max(0, match.start() - 40):match.start()].rsplit("\n", 1)[-1])
        if cash and worth(cash.group(0)) >= 300:
            near += 1
    named = people or worker or addressed(text[:4000])
    if near and named and len({p[2] for p in people}) <= 4 and not GENERAL_PAY.search(low):
        first = not people or people[0][0] < 160 or worker or re.search(r"\b(?:and|und|et|y|e|en|i|och)\s*$", text[max(0, people[0][0] - 6):people[0][0]])
        if near >= 2 or first or PERIOD.search(low):
            yield "pay data of one person", "a paper with a name and pay", LIKELY, "", 1
    own = OWN_PAY.findall(text) if len(text) < 1500 else []
    if own and not people and not GENERAL_PAY.search(low) and len({m.group(0).lower() for m in OWN_GOAL.finditer(low)}) >= 1 and len(FIGURE.findall(text)) >= 2:
        yield "pay data of one person", "a note on one's own pay", LIKELY, "", 1


def pay_in_records(text, low, ctx):
    """Exports of a personnel system: the same few fields again and again, one of them a name and one an amount."""
    names = [(m.start(), m.group(2)) for m in itertools.islice(re.finditer(r"(?im)^[ \t]*([\w .\-]{0,30}(?:name|last|surname|nom|nombre|nome|naam|namn|imie|employee|mitarbeiter|empleado|dipendente|pracownik|worker)[\w .\-]{0,12}): (\S[^\n]{2,60})$", text[:200000]), 500)]
    if len(names) < 2:
        return
    good, step = 0, max(200, min(2000, 2 * (names[-1][0] - names[0][0]) // len(names)))
    for number, (start, _) in enumerate(names):
        end = names[number + 1][0] if number + 1 < len(names) else start + step
        block = text[start:min(end, start + step)]
        for m in re.finditer(r"(?im)^[ \t]*([\w .\-]{0,40}): (\d[\d.,' ]{2,12})$", block):
            if re.search(r"(?i)(?<![^\W_])(?:base|comp|gross|net|salary|wage|pay|monthly|annual|compensation|ctc|bonus|" + PAID.pattern[len("(?i)(?<![^\\W_])(?:"):-len(")(?![^\\W_])")] + r")(?![^\W_])", m.group(1).replace("_", " ")) and worth(m.group(2)) >= 300:
                good += 1
                break
    if good >= 2 and good >= 0.5 * len(names) and not re.search(r"(?i)\b(?:sku|stock|quantity|qty|order|invoice|warehouse|price|weight)\b", low[:20000]):
        yield "pay list", "export of a personnel system", LIKELY, "", good


def pay_in_code(text, ctx):
    """A script with the pay of people by name in it."""
    rows = re.findall(r"[\"']" + NAME_WORD + r",? " + NAME_WORD + r"[\"']\s*(?::|,|=>|=|\))\s*[({\[]?\s*[\"']?(\d[\d_.,]{2,10})\b", text[:60000])
    if len(rows) >= 3 and statistics.median(worth(r.replace("_", "")) for r in rows) >= 800 and re.search(r"(?i)salar|wage|payroll|(?<![a-z])pay(?![a-z])|gehalt|gehälter|lohn|salaire|sueldo|stipend|bonus|compensation|wynagrodz|(?<![a-z])raises?(?![a-z])", text[:60000] + ctx["rel"].rsplit("/", 1)[-1]):
        yield "pay list", "names with amounts in a program", LIKELY, "", len(rows)


def work_of_people(text, low, ctx):
    """What somebody thinks of the work of one named person, or of several, one line each."""
    lines = text[:30000].split("\n")
    if CALIBRATED.search("\n".join(lines[:4])) and not COURSE.search(low[:600]) and not ABOUT_THING.search(low[:600]):
        graded = {people_in(x, 2)[0][2] for x in lines[:600] if 8 < len(x) < 300 and re.search(r"[^\d.,/\-](?:[1-5](?:[.,]\d)?|[A-E][+\-]?)(?=[\s,;.)]|$)", x) and people_in(x, 2)}
        if len(graded) >= 3:
            yield "appraisal list", "names with grades, line by line", LIKELY, "", len(graded)
            return
    sides = len(text) < 20000 and GOOD_SIDES.search(text) and BAD_SIDES.search(text)
    if not any(p.search(low[:30000]) for p in JUDGING) and not SELF.search(low[:600]) and not sides:
        return
    general = bool(FOR_ALL.search(low[:3000])) or bool(TEMPLATE.search(text[:3000]))
    if general and not WORKER.search(text[:4000]):
        return
    things = {m.group(0) for m in ABOUT_THING.finditer(low[:8000])}
    file_words = " ".join(NAME_PARTS.findall(ctx["rel"].rsplit("/", 1)[-1])).lower()
    judged = set()
    for line in lines[:1500]:
        m = re.match(r"^[ \t\-*•\d.)|]{0,8}(" + NAME_WORD + r"(?:,? " + NAME_WORD + r")?)(?: \([^)\n]{1,40}\))?\s*(?::|-|–|—|->|=>|→|\||,|;|\t)\s*([^\n]{6,400})$", line)
        if m and not (set(m.group(1).replace(",", "").split()) & (TITLES | NOT_A_NAME)) and judgements(m.group(2).lower()):
            judged.add(m.group(1))
    if len(judged) >= 3 and len(things) < 3:
        yield "appraisal list", "names with judgements, line by line", LIKELY, "", len(judged)
        return
    if len(text) > 20000:
        return
    title = " ".join([x for x in lines[:12] if x.strip()][:3]).lower() + " " + file_words
    said = set(judgements(low)) | ({"sides"} if sides else set())
    if SELF.search(title) and (said or MY_WORK.search(low)) and len(text) < 8000:
        yield "appraisal of one person", "somebody's view of their own work", LIKELY, "", 1
        return
    body = NOT_SUBJECT.sub("", text)
    body = re.sub(r"(?m)^\W?\[?\d[\d./:, \-]{4,22}\]?\s?[^\n:]{2,40}: ", "", body)  # who writes in a chat is not who is judged
    people = [p for p in people_in(body, 60)]
    if said and not people and len(text) < 8000 and len(things) < 2 and not general:  # `working with Jonas is hard, he misses every deadline`
        named = [n for m in itertools.islice(FIRST_NAME.finditer(body), 60) for n in m.groups() if n and n not in TITLES and n not in NOT_A_NAME and not NOUN.search(n)]
        if (named or addressed(body)) and not about_a_thing(text, low) and (len(said) >= 2 or ABOUT_WORK.search(title)):
            yield "appraisal of one person", "judgements about one person's work", LIKELY, "", 1
    if not said or not people:
        return
    worker = WORKER.search(text[:4000])
    topic = ABOUT_WORK.search(title) or any(len(m.group(0)) > 3 and m.group(0) not in ("potential", "performance", "restructuring", "succession", "shortlist", "praise", "talent") for m in ABOUT_WORK.finditer(low))
    if len(things) >= 2 and not worker and not ABOUT_WORK.search(title):
        return
    first = {re.split(r"[ ,]", p[2])[0] for p in people}
    close = 0  # judgements in a line that also names the person, or right below the name
    for start, end, name in people[:20]:
        close += bool(judgements(body[start:end + 200].lower()))
    again = any(judgements(x.lower()) for x in lines for f in first if re.search(r"\b" + re.escape(f) + r"\b", x)) if len(first) < 12 else False
    if about_a_thing(text, low):
        yield "appraisal of one person", "judgements about one person's work", LOOK, "", 1
    elif worker or sides and people[0][0] < 160 or topic and (close or again or people[0][0] < 160) or len(said) >= 2 and (again or people[0][0] < 160) and len(things) < 2:
        yield "appraisal of one person", "judgements about one person's work", LIKELY, "", 1
    elif close or again:
        yield "appraisal of one person", "judgements about one person's work", LOOK, "", 1


def judged_table(rows):
    """A table with a column of people and a column of judgements, in words or as the same few grades."""
    head, below = [c.strip().lower() for c in rows[0]], rows[1:200]
    if len(below) < 3 or COURSE.search(" ".join(head)):
        return
    width = min(max(len(r) for r in rows[:50]), 40)
    column = lambda i: [r[i].strip() if i < len(r) else "" for r in below]  # noqa: E731
    names = [i for i in range(width) if not (i < len(head) and THINGS.search(head[i])) and sum(1 for v in column(i) if NAME.match(v) and not FIRM.search(v)) >= 0.6 * len(below)]
    who = names or [i for i, h in enumerate(head) if re.search(r"(?<![^\W_])(?:emp(?:loyee)?|staff|last name|surname|nachname|personalnummer|mitarbeiter|matricule|nom|apellido\w*|cognome|achternaam|nazwisko|efternamn|pracownik|medarbetare)(?![^\W_])", h)]
    if not who:
        return
    for i in range(width):
        values = [v.lower() for v in column(i) if v]
        if i in who or len(values) < 0.6 * len(below):
            continue
        if sum(1 for v in values if len(v) > 8 and judgements(v)) >= 0.5 * len(values):
            yield "appraisal list", "table with names and judgements", LIKELY, "", len(values)
            return
    if names and GOALS.search(" ".join(head)):
        for i in range(width):
            if i not in names and sum(1 for v in column(i) if re.match(r"^\d{1,3}(?:[.,]\d)?\s?%$", v) or MARK.match(v)) >= 0.8 * len(below):
                yield "appraisal list", "table with people and what they reached", LIKELY, "", len(below)
                return
    marked = [i for i, h in enumerate(head) if i not in who and re.search(r"(?<![^\W_])(?:score|rating|grade|note|bewertung|ocena|omdöme|calificación|classificação|giudizio|oordeel|performance|potential)(?![^\W_])", h)]
    grades = [i for i in marked if column(i) and sum(1 for v in column(i) if re.match(r"^(?:[1-5](?:[.,]\d)?|[A-Ea-e][+\-]?|low|medium|high|niedrig|mittel|hoch)$", v)) >= 0.8 * len(below)]
    if len(grades) >= 2 or grades and any(re.search(r"calibrat|kalibr|review|manager|chef|appraisal", h) for h in head):
        yield "appraisal list", "table with people and grades", LIKELY, "", len(below)


class Scan:
    def __init__(self, extra_words=None):
        words = {k: v + list((extra_words or {}).get(k, [])) for k, v in WORDS.items()}
        self.words = {k: words_pattern(v) for k, v in words.items()}
        everything = [w for k in ("pay_strong", "review_strong", "password") for w in words[k]]
        self.plain = {k: sorted({max(w.lower().strip("*").split(), key=len) for w in v}) for k, v in words.items()}
        known = re.compile(LABEL, re.X)
        self.label_words = ["pass", "pwd", "pw", "pswd", "pword", "psswd", "paswd", "psw", "secret", "token", "key", "credential", "authtok"] + [w.lower() for w in words["password"]] + [w.lower().split()[0] for w in words["password"] if not w.startswith("p")]
        self.foreign, self.ready = sorted({w.lower() for w in words["password"] if not known.search(w.lower())}, key=len, reverse=True), {}
        fixed = {"pass", "pwd", "pw", "pswd", "psswd", "paswd", "psw", '"auth"', "authorization", "kinit", "secret", "token", "key", "credential", "://", "$6$", "$5$", "$y$", "$1$", "$2", "$apr1$", "{ssha", "{sha", "iban", "aadha", "username", "login", " -p ", "/p:", "/rp ", ":aad3b435"}
        fixed |= {t for _, triggers, _, _ in FORMATS for t in triggers} | {t for _, triggers, _ in DISGUISED for t in triggers} | {word for word, _ in COMMANDS if word not in ("set", "echo", "machine")}
        heads = {w.lower().strip("*").split()[0] for w in everything if len(w) > 2} | set(fixed)
        heads |= {w.upper() for w in heads if re.search(r"[^\x00-\x7f]", w)}
        self.trigger = re.compile(b"|".join(re.escape(w.encode("utf-8")) for w in sorted(heads, key=len, reverse=True)))
        self.key = os.urandom(32)

    def label_for(self, low):
        """The label pattern with only those foreign words that occur in this text at all."""
        here = tuple(w for w in self.foreign if w in low)
        if here not in self.ready:
            if len(self.ready) > 500:
                self.ready.clear()
            own = [(r"(?<![^\W_])%s(?![^\W_])" if re.match(r"[\u0000-\u058f\u0900-\u0dff]", w) else "%s") % re.escape(w) for w in here]
            self.ready[here] = re.compile("|".join([LABEL] + own), re.X)
        return self.ready[here]

    def secrets(self, text, ctx):
        """Yields (kind, rule, level, value)."""
        low = text.lower()
        for name, triggers, pattern, test in FORMATS:
            if any(t in low for t in triggers):
                for match in pattern.finditer(text):
                    value = match.group(match.lastindex or 0)
                    level = 0 if "EXAMPLE" in value.upper() else test(match)
                    if level:
                        yield "token", name, level, value
        if "-----begin" in low:
            for match in KEY_HEAD.finditer(text):
                body = text[match.end():match.end() + 20000]
                end = body.find("-----END")
                yield self.private_key(match.group(1), body[:end] if end > 0 else "")
        if "putty-user-key-file" in low:
            yield ("private key with passphrase", "PuTTY key", LOOK, "") if "encryption: none" not in low else ("private key", "PuTTY key", CERTAIN, text[:3000])
        if "://" in low and "@" in low:
            for match in URL_LOGIN.finditer(text):
                user, value, host = match.groups()
                if not user and ":" in value:
                    continue
                level = judge(value, False, False)
                if level == LIKELY or (level == LOOK and user):
                    fake = re.search(r"(?i)(?:^|\.)example\.|^(?:host\w*|server|foo|bar|proxy|localhost|127\.0\.0\.1|hostname)$", host) or re.match(r"(?i)user(?:name)?$|foo$", user)
                    plain_word = IDENTIFIER.match(value) and not (len(value) >= 8 and re.search(r"[A-Z\-_.]", value))
                    yield "password", "login in a web address", LOOK if fake or plain_word else LIKELY, value
        for word, match in ((word, m) for word, pattern in COMMANDS if word.lower().strip() in low or word == "password password" and "password" in low for m in pattern.finditer(text)):
            value = match.group(1).strip("\"'")
            level = judge(value, False, False) if not re.search(r"(?i)\b(?:login|user|username)\s+(?:anonymous|ftp)\s", match.group(0)) else 0
            if level == LOOK and (PHRASE.match(value) or len(value) >= 8 and ctx["loose"] and word not in ("send", "sendln", "sendline", "set", "password password")):
                level = LIKELY
            if word in ("send", "sendln", "sendline") and level == LOOK and "assword" in text[max(0, match.start() - 80):match.start()]:
                level = LIKELY  # the answer to a prompt
            if level == "hash":
                yield "password hash", "device configuration", LIKELY, value
            elif level:
                yield "password", "password on a command line", level, value
        if "authorization" in low:
            for match in BASIC.finditer(text):
                value = match.group(2)
                if match.group(1).lower() == "basic":
                    try:
                        value = base64.b64decode(value + "=" * (-len(value) % 4)).decode("utf-8").split(":", 1)[1]
                    except (ValueError, IndexError, UnicodeDecodeError, binascii.Error):
                        continue
                    if judge(value, False, False) in (LOOK, LIKELY):
                        yield "password", "Authorization header", LIKELY, value
                elif judge(value, True, False) == LIKELY:
                    yield "token", "Authorization header", LIKELY, value
        if '"auth"' in low:
            for match in re.finditer(r'"auth"\s*:\s*"([A-Za-z0-9+/=]{8,4000})"', text):
                try:
                    value = base64.b64decode(match.group(1)).decode("utf-8").split(":", 1)[1]
                except (ValueError, IndexError, UnicodeDecodeError, binascii.Error):
                    continue
                if judge(value, False, False) in (LOOK, LIKELY):
                    yield "password", "login of a container registry", CERTAIN, value
        if ctx["pgpass"]:
            for match in re.finditer(r"(?m)^(?!#)[^:\s]+:(?:\d+|\*):[^:\s]+:[^:\s]+:(\S+)$", text):
                yield "password", "PostgreSQL password file", CERTAIN, match.group(1)
        if "$" in low:
            for match in SHADOW.finditer(text):
                yield "password hash", "copy of a shadow file", LIKELY, match.group(0)
        if any(word in low for word in self.label_words) and not LOCKFILE.search(ctx["rel"]):
            for item in self.labels(text, low, ctx):
                yield item
        for item in self.shapes(text, low, ctx):
            yield item

    @staticmethod
    def private_key(kind, body):
        compact = re.sub(r"\s", "", re.sub(r"(?m)^[\w\-]+:.*$|^=[A-Za-z0-9+/]{4}\s*$", "", body))
        if "ENCRYPTED" in kind or "Proc-Type: 4,ENCRYPTED" in body:
            return "private key with passphrase", "private key", LOOK, ""
        try:
            whole = re.sub(r"\\n|\\", "", compact)[:4000]
            raw = base64.b64decode(whole[:len(whole) // 4 * 4])
        except (ValueError, binascii.Error):
            raw = b""
        if raw.startswith(b"openssh-key-v1\0") and raw[19:23] != b"none":
            return "private key with passphrase", "private key", LOOK, ""
        real = len(raw) >= 40 and entropy(raw.decode("latin-1")) > 4.5
        return "private key", "private key", CERTAIN if real else 0, compact

    @staticmethod
    def is_label(text, start, end):
        """False when the letters are part of another word or of a random string, or mean something else."""
        word, before = text[start:end], text[max(0, start - 40):start]
        run = re.search(r"[A-Za-z0-9+/]*\Z", before).group(0)
        no = HEAD_NO.search(before)
        if no and no.group(0).strip(" _-").lower() in ("with", "use", "by"):  # `log in as x with password: value`
            no = not re.match(r"\s{0,3}[:=]\s*\S|\s+(?=\S*\d)(?=\S*[a-zA-Z])\S{6,}|\s+[a-z]+\s+(?:for|on|at|to)\s|\s+[\"'][^\"'\s]{4,64}[\"']", text[end:end + 90])
        if len(run) > 20 or no:
            return False
        if len(word) <= 4:  # pass, pwd, pw, mdp
            if run[-1:].isalnum() and not (word[0].isupper() and run[-1:].islower()) and not SHORT_OWNER.search(run.lower()):
                return False
            if word == "PWD":  # the working directory of a shell, except in DB_PWD= or UID=..;PWD=..
                return before.endswith("_") and not before.endswith("OLD_") or bool(re.search(r"(?i)(?:uid|user)[^\n]{0,40}[;\n]\s*\Z", before))
            if word == "PASS":  # the result of a test, except in DB_PASS= or PASS='..'
                return before.endswith("_") or text[end:end + 1] == "=" or bool(re.search(r"[A-Z]{2}\Z", before) and re.match(r"\s{0,3}[?:+]?=\s", text[end:end + 6]))
        return True

    @staticmethod
    def value_after(text, start, end, code):
        """The value behind a label, or None. In program code only a closed text in quotes counts, or a connection string."""
        window = text[end:end + 380]
        found = AFTER.match(window)
        if not found or TAIL_NO.match(found.group("tail") or "~"):
            return None, window, bool(found)
        sep, quote = found.group("sep"), found.group("q")
        if code and sep in ("->", "→", "|", "is", "ist", "est", "es"):
            return None, window, False
        if quote:
            head = re.search(r"([\"'`]?)[\w\-. ]{0,40}\Z", text[max(0, start - 41):start]).group(1)
            if head == quote and quote not in found.group("close"):
                return None, window, False  # this quote closes the text in which the label stands
            if code and window[found.end():found.end() + 1] != quote:
                return None, window, False
            return found.group("quoted").strip(), window, False
        value = found.group("bare")
        if code:
            joined = sep == "=" and JOINED.search(text[max(0, start - 260):start])
            return (re.split(r"[;&\"']", value)[0] if joined else None), window, False
        value = value.rstrip(",;")
        words = re.match(r"^[a-z]{4,}(?:[.\-][a-z]{4,}){2,4}$", value) and not re.search(r"pass|secret|conf|env|settings|values|self|this|data", value)
        return (None if CODE_WORD.match(value) and re.search(r"[.(\[]|->|::", value) and not words else value), window, False

    def labels(self, text, low, ctx):
        """`password = value` in its many forms: as a setting, in a sentence, or the other way round."""
        if re.search(r"(?m)^kind:\s*SealedSecret|^sops:|\"sops\":", text):
            return
        same, code = len(low) == len(text), ctx["code"]
        for number, match in enumerate(self.label_for(low).finditer(low if same else text)):
            if number > LIMITS["hits"]:
                break
            (start, end), tokenlike = match.span(), bool(match.group("token"))
            if text[end:end + 1] == "@" and re.search(r"://[^\s/@]{0,64}:\Z", text[max(0, start - 80):start]) or re.search(r"(?i)\b(?:login|user|username)\s+(?:anonymous|ftp)\s+\Z", text[max(0, start - 30):start]):
                continue  # `postgres://user:password@host`: the word stands for the value; and everybody may be `anonymous`
            if code and end - start == 2 and len(re.findall(r"(?<![\w$])\w{2}=[\"']", text[max(0, start - 2000):start + 2000])) >= 8:
                continue  # shortened names in packed JavaScript
            if not self.is_label(text, start, end) or (code and "\n" not in text[max(0, start - 1000):start] and start > 1000):
                continue
            value, window, refused = self.value_after(text, start, end, code)
            near = bool(NEAR.search(text[max(0, start - 200):start])) or bool(NEAR.search(window[:200]))
            if tokenlike and ctx["ext"] in CONFIG and near and text[start:end].lower() == "secret" and not re.search(r"[\w\-]\Z", text[max(0, start - 1):start]):
                tokenlike = False  # `secret = value` beside a host is the password of a device
            level, value = self.as_setting(text, start, end, value, window, tokenlike, near, ctx) if value else (0, value)
            if level is None:
                continue
            if ctx["words_file"]:
                level = 0 if not value or classes(value) < 4 else LOOK
            elif not level and not tokenlike and not code and not refused:
                level, value = self.as_sentence(text, start, window.split("\n", 1)[0], near, ctx)
                if not level and ctx["loose"]:
                    level, value = self.value_before(text, start)
            if level == "hash":
                yield "password hash", "labelled hash", LIKELY if ctx["ext"] in ("ldif", "htpasswd", "sql") else LOOK, value
            elif level:
                yield ("token" if tokenlike else "password"), ("labelled secret" if tokenlike else "labelled password"), level, value

    @staticmethod
    def as_setting(text, start, end, value, window, tokenlike, near, ctx):
        """(level, value) for a value that stands right behind its label. Level None: this is a structure, look no further."""
        code, line, label = ctx["code"], window.split("\n", 1)[0], text[start:end].lower()
        value = unwrap(value)
        if value[:1] in "{[(<|>" and not code and not CRYPT.match(value):
            return None, value
        rest = line[line.find(value):].strip() if value in line else value
        if "phrase" in label and not code and re.match(r"^[a-zà-ÿ]{3,12}(?: [a-zà-ÿ]{3,12}){2,7}$", rest):
            value = rest
        words = value.split()
        level = 0 if len(value) > 100 and not tokenlike else judge(value, tokenlike, " " in value)
        if len(words) > 1:
            phrase = (not code and not tokenlike and 3 <= len(words) <= 8 and all(re.match(r"^[a-zà-ÿ]{3,12}$", w) for w in words)
                      and not re.search(r"(?i)\b(?:the|you|your|this|with|must|for|and|from|same|like|will|have|been|same|should|please|usual|of|to|bitte|eingeben|field|die|der|les?|une?|debe|para|como|este|esta|wird|nicht|eine?|vous|votre|pour)\b", value))
            if phrase:
                whole = len(words) >= 4 and near and all(len(w) >= 4 for w in words)
                return LIKELY if "phrase" in label or whole else LOOK, value
            return 0 if code or len(words) > 4 or level == "hash" else min(level, LOOK), value
        tail = line[line.find(value) + len(value):].strip(" \t\"'`,;)}|") if value in line and not re.match(r"=\S", window) else ""
        if level in (LOOK, LIKELY) and not code and re.match(r"[^\W\d_]+(?:\s|$)", tail) and classes(value) < 3 and not re.match(r"(?i)(?:for|on|by|user|host|roles?|sslmode|dbname|port)\b", tail):
            return 0, value  # the first word of a sentence
        if level == LOOK and not tokenlike and PHRASE.match(value) and re.match(r"[\"']?\s{0,30}(?:[:=：]|=>)", window) and not ctx["words_file"] and (not code or window.lstrip(" :=")[:1] in "\"'"):
            return LIKELY, value
        if level == LOOK and not tokenlike:
            stands = re.match(r"[\"']?\s{0,3}(?:[:=]|=>)", window) and (not IDENTIFIER.match(value) or SETTING.search(text[max(0, start - 200):start] + "\n" + window[len(line):][:160]))
            setting = stands and not (HEX.match(value) and len(value) >= 16) and len(value) >= 6 and near and not ctx["words_file"]
            if code:  # a weak one counts in a list of settings: 'USER': .., 'PASSWORD': '..'
                level = LIKELY if setting and re.match(r"[\"']\s*:", window) and re.search(r"(?i)[\"'](?:user\w*|host)[\"']\s*:\s*[\"']", text[max(0, start - 200):start] + window[:200]) else 0
            elif ctx["ext"] in CONFIG or ctx["loose"]:
                level = LIKELY if setting or (stands and near and re.match(r"^\d{6,8}$", value)) else LOOK
            elif IDENTIFIER.match(value) and not near:
                level = 0
        return level, value

    @staticmethod
    def as_sentence(text, start, line, near, ctx):
        """`the password for that machine is VALUE`, or a value alone behind the word."""
        quoted = re.match(r"[ \t]{1,4}[\"“„]([^\s\"”“]{4,64})[\"”“]", line)
        if quoted and ctx["loose"] and judge(quoted.group(1), False, True) == LIKELY:
            return LIKELY, quoted.group(1)
        given = re.match(r"\s?[^\W\d_]{0,14}\s?[:：]\s{1,3}(\S{8,64})\s*$", line)
        if given and ctx["loose"] and near and IDENTIFIER.match(given.group(1)) and re.search(r"[a-z][_\-.][A-Za-z]", given.group(1)) and judge(given.group(1), False, False):
            return LIKELY, given.group(1)
        own_line = re.match(r"[ \t]{1,8}[\"']?([^\s\"'<>]{6,64})[\"']?[ \t]*$", line)
        if own_line and re.search(r"(?:^|\n)[ \t]*\w{0,8}$", text[max(0, start - 20):start]) and (ctx["loose"] or ctx["ext"] in CONFIG) and near and judge(own_line.group(1), False, False) and (
                PHRASE.match(own_line.group(1)) or ctx["ext"] in ("conf", "cfg", "cnf", "ini") and re.search(r"[A-Z\d]", own_line.group(1))):
            return LIKELY, own_line.group(1)
        spoken = PROSE.match(line)
        mixed = None if spoken else re.match(r"[ \t]{1,4}([^\s\"'“”<>]{8,64})(?=[\s,;])", line)
        if mixed and re.search(r"[^\W\d_][;|][^\W\d_]", mixed.group(1)):
            mixed = None  # the next field of a table
        if mixed and classes(mixed.group(1)) >= 3 and re.search(r"\d", mixed.group(1)) and judge(mixed.group(1), False, True) == LIKELY and not NO_VALUE.search(mixed.group(1)):
            return LIKELY if ctx["loose"] else LOOK, mixed.group(1)
        plain = None if spoken else PLAIN.match(line)
        if not spoken and not plain:
            return 0, None
        value = (spoken or plain).group(1).rstrip(".,;:)،。")
        if plain and re.search(r"[=(]|\w/\w|[^\W\d_][;|][^\W\d_]", value) or value.count("(") > value.count(")"):
            return 0, None
        level = judge(value, False, True)
        alone = plain and not text[text.rfind("\n", 0, start) + 1:start].strip(" \t-*•")
        if level == LOOK or (level == LIKELY and plain and not re.search(r"[^\w\-./:]", value)):
            level = 0 if not ctx["loose"] else LIKELY if near and len(value) >= 6 and (alone or re.search(r"\d", value) and (spoken or classes(value) > 2)) else LOOK
        elif not level and ctx["loose"] and near and re.match(r"^[a-z]+\d{2,5}$|^\d{6,8}$|^[a-z]{5,}(?:[.\-][a-z]{4,}){0,4}$", value):
            level = LIKELY if spoken and re.search(r"\d|\w[.\-]\w", value) else LOOK if alone else 0
        return level, value

    @staticmethod
    def value_before(text, start):
        """`... uses VALUE as password`."""
        before = re.search(r"(?i)(?:uses?|with|set|is|=|:)\s+[\"'„“]?([^\s\"'”“]{6,40})[\"'”“]?\s+(?:as|for|as the|als)\s+(?:the\s+)?\Z", text[max(0, start - 80):start])
        if before and judge(before.group(1), False, True) in (LOOK, LIKELY):
            return LIKELY if classes(before.group(1)) >= 3 else LOOK, before.group(1)
        return 0, None

    def shapes(self, text, low, ctx):
        for number, (pattern, group) in enumerate(SHAPES):
            for match in places(number, pattern, text, low):
                value = match.group(group)
                if re.match(r"^[\d:.\-/]+$", value) and len(value) < 8 or re.match(r"^\d+:\d+", value):
                    continue  # a port or a port pair
                if number == 1 and re.search(r"(?:mysql|mariadb)\w*\s[^\n]*\s-p\s", match.group(0)):
                    continue  # `mysql -p name`: this one asks for the password, and the name is a database
                level = judge(value, False, False)
                if level in (LOOK, LIKELY):
                    sure = level == LIKELY or number in (0, 8) or number in (1, 6, 7) and (ctx["ext"] in CONFIG or HISTORY.search(ctx["rel"]))
                    yield "password", "password in a command or call", LIKELY if sure else LOOK, value
        if "https://" in low:
            for match in HOOK.finditer(text):
                if any(len(part) >= 16 and re.search(r"\d", part) and entropy(part) > 3 for part in match.group(1).split("/")):
                    yield "token", "address that lets everybody post", LIKELY, match.group(1)
        for match in NAMED_KEY.finditer(text) if ctx["ext"] in CONFIG or ctx["loose"] else []:
            if judge(match.group(1), False, False) == LIKELY or PHRASE.match(match.group(1)) or HEX.match(match.group(1)) and len(match.group(1)) >= 32:
                yield "token", "key in the settings of a program", LIKELY, match.group(1)
        for name in {a or b for a, b in SHELL_LOGIN.findall(text[:200000])} if "$" in low else ():
            for match in re.finditer(SHELL_VALUE % name, text[:200000]):
                if judge(match.group(1), False, False) in (LOOK, LIKELY):
                    yield "password", "value of a variable used to log in", LIKELY, match.group(1)
        if ctx["ext"] in CONFIG and re.search(r"(?im)^\s*\[|user|level|operator", text):
            for match in re.finditer(r"(?im)^\s*(?:pin|pincode|access_?code)\s*=\s*[\"']?(\d{4,8})[\"']?\s*$", text):
                yield "password", "code of a door, card or device", LIKELY, match.group(1)
        strange = [m.group(1) for m in re.finditer(r"(?i)\b(?:unknown|invalid|illegal|failed|no such)\b[^\n]{0,40}\buser(?:name)?[ =:]+[\"']?([^\s\"',;]{8,40})", text[-400000:])]
        strange = {v for v in strange if judge(v, False, True) == LIKELY and classes(v) >= 3 and re.search(r"\d", v) and not NO_VALUE.search(v)}
        for value in strange if len(strange) <= 3 else ():
            yield "password", "typed as a user name, now in a log", LIKELY, value
        if not ctx["code"]:
            for match in SEED.finditer(text):
                if re.search(r"[2-7]", match.group(1)) or " " in match.group(1):
                    yield "token", "seed of one-time codes", LIKELY, match.group(1)
        if SECRETS_FILE.search(ctx["rel"]):
            for match in re.finditer(r"(?m)^[\w.@\-]{1,64}:([^\s:]{4,64})\s*$", text):
                if judge(match.group(1), False, False) in (LOOK, LIKELY):
                    yield "password", "user and password side by side", LIKELY, match.group(1)
        if "base64" in low:
            for match in BASE64_WORD.finditer(text):
                value = unwrap(match.group(1))
                if value != match.group(1) and judge(value.strip(), False, False) in (LOOK, LIKELY):
                    yield "password", "only written in base64", LIKELY, value
        if "frombase64string" in low or "b64decode" in low or "atob(" in low:
            for match in list(re.finditer(r"[\"']([A-Za-z0-9+/]{8,200}={0,2})[\"']", text))[:50]:
                raw = base64.b64decode(match.group(1)) if len(match.group(1)) % 4 == 0 else b""
                value = raw.decode("utf-16-le" if raw[1::2].count(0) * 2 >= len(raw) - 1 else "latin-1", "replace")
                if re.match(r"^[\x20-\x7e]+$", value) and judge(value, False, False) == LIKELY and classes(value) >= 3:
                    yield "password", "only written in base64", LIKELY, value
        if "_auth" in low:
            for match in re.finditer(r"(?m)(?:^|:)_auth\s*=\s*[\"']?([A-Za-z0-9+/]{8,400}={0,2})", text):
                value = unwrap(match.group(1))
                if ":" in value:
                    yield "token", "login of a package registry", CERTAIN, value
        if ctx["rel"].endswith("lesshst"):
            for match in re.finditer(r"(?m)^\"(\S{8,64})$", text):
                if judge(match.group(1), False, True) == LIKELY and re.search(r"\d", match.group(1)) or judge(match.group(1), False, True) and re.search(r"[a-z]{4,}\d{2,}$", match.group(1)):
                    yield "password", "typed as a word to search for", LIKELY, match.group(1)
        if HISTORY.search(ctx["rel"]):
            for value in self.typed_at_prompt(text):
                yield "password", "typed at the wrong prompt", LIKELY, value
        if '"kty"' in low or "\nkty: " in "\n" + low:
            for match in re.finditer(r"(?m)(?:\"d\"\s*:\s*\"|^d: )([\w\-]{20,})", text):
                yield "private key", "private web key", CERTAIN, match.group(1)
        if "[passwords]" in low:
            for match in re.finditer(r"(?m)^[\w\-]+\d*:[\w.\-]+@[\w.\-]+=([A-Za-z0-9+/=]{8,400})\s*$", text):
                yield "password", "saved in a terminal program", LIKELY, match.group(1)
        if "chpasswd" in low:
            spot = text.find("chpasswd")
            for match in LOGIN_LINES.finditer(text[max(0, spot - 600):spot + 600]):
                level = judge(match.group(2), False, False)
                if match.group(1) not in ("expire", "list", "users", "name", "type", "hostname") and level:
                    yield ("password hash", "labelled hash", LIKELY, match.group(2)) if level == "hash" else ("password", "user and password side by side", LIKELY, match.group(2))
        for match in itertools.islice(re.finditer(r"LS0tLS1CRUdJTi[A-Za-z0-9+/]{40,}={0,2}", text), 20):        # a file with a key, packed once more: `client-key-data` and the like
            if KEY_HEAD.search(base64.b64decode(match.group(0)[:80]).decode("ascii", "replace")):
                yield "private key", "a key packed as text", CERTAIN, match.group(0)
        if ctx["code"]:
            for match in itertools.islice(IN_CODE.finditer(text), 20):
                value = match.group(match.lastindex)
                if judge(value, False, False) in (LOOK, LIKELY) and not NO_VALUE.search(value):
                    yield "password", "password written into a program", LIKELY, value
        for match in WINDOWS_HASH.finditer(text):
            yield "password hash", "copy of a Windows account database", LIKELY, match.group(0)
        for name, triggers, pattern in DISGUISED:
            if all(t in low for t in triggers):
                for match in pattern.finditer(text):
                    yield "password", "only disguised, not encrypted (%s)" % name if name != "browser" else "saved in a browser", LIKELY if name != "browser" else LOOK, match.group(1)
        if DRIVE_KEY.search(text):
            yield "private key", "recovery key of a drive", CERTAIN, DRIVE_KEY.search(text).group(0)
        if (CODES.search(text) or CODES.search(ctx["rel"])) and len(ONE_CODE.findall(text)) >= 5 and not ctx["code"]:
            yield "token", "recovery codes", LIKELY, ONE_CODE.search(text).group(1)
        if ctx["loose"] and len(text) < 200000:
            for match in PIN.finditer(text):
                yield "password", "code of a door, card or device", LIKELY if match.group(1) or match.group(3) else LOOK, match.group(2) or match.group(3) or match.group(4)
            for match in list(AT_HOST.finditer(text))[:50]:
                level = judge(match.group(1), False, False)
                if level in (LOOK, LIKELY) and not NO_VALUE.search(match.group(1)):
                    yield "password", "password beside a login", level, match.group(1)
            for match in list(BEHIND_HOST.finditer(text))[:50]:
                value = match.group(2)
                if ID_NAME.search(match.group(1)):
                    continue
                if judge(value, False, False) in (LOOK, LIKELY) and not NO_VALUE.search(value) and not IDENTIFIER.match(value) or re.match(r"^[a-z]{4,}(?:[.\-][a-z]{4,}){2,4}$", value):
                    yield "password", "password beside a login", LIKELY, value
            for pattern in (LOG_IN_WITH, KEY_FOR, WIFI_KEY):
                for match in list(pattern.finditer(text))[:20]:
                    value = match.group(match.lastindex).rstrip(".,;:!?)") if len(match.group(match.lastindex)) > 6 and match.group(match.lastindex)[-1] in ".,;:)" else match.group(match.lastindex)
                    good = judge(value, False, pattern is not WIFI_KEY)
                    if PHRASE.match(value) or pattern is WIFI_KEY and re.match(r"^\d{8,20}$", value) or good == LIKELY and re.search(r"\d", value) and (pattern is WIFI_KEY or not NO_VALUE.search(value)):
                        yield "password", "password in a sentence", LIKELY, value
            if len(text) < 60000:
                for match in list(STRONG_WORD.finditer(text))[:200]:
                    value = match.group(1).rstrip(".,;:)")
                    if classes(value.replace("_", "")) == 4 and judge(value, False, True) == LIKELY and not NO_VALUE.search(value) and not re.search(r"[/\\=]|[,;][^,;]*[,;]", value) and TALKS_OF_LOGIN.search(text[max(0, match.start() - 220):match.start()]):
                        yield "password", "looks like a password, in a text about a login", LIKELY, value
            for mark in ";,\t|":
                for item in self.logins_by_shape([x.split(mark) for x in text.split("\n", 200)[:200] if x.count(mark) >= 2]):
                    yield item[:4]
            for match in KEY_BELOW.finditer(text):
                if judge(match.group(1), False, False) in (LOOK, LIKELY) and re.search(r"\d", match.group(1)):
                    yield "password", "key of a wireless network", LIKELY, match.group(1)
            for item in self.said(text, ctx):
                yield item
            for value in self.answers(text):
                yield "password", "answer to a question for a password", LIKELY, value
            rows = [m for m in FIELDS.finditer(text) if not BLOB_LINE.match(m.group(0).strip()) and not PUBLIC_ID.search(m.group(3)) and judge(m.group(3), False, False) in (LOOK, LIKELY) and not NOT_PAIR.search(m.group(3)) and not re.match(r"^[a-z]+$", m.group(3)) and not re.match(r"^\d{1,3}(?:\.\d{1,3}){3}$|^[0-9a-f]{2}(?:[:\-][0-9a-f]{2}){5}$", m.group(2)) and not SERIAL.search(text[:300])]
            for match in rows[:30]:
                yield "password", "host, user and password in one line", LIKELY if len(rows) >= 2 and sum(judge(m.group(3), False, False) == LIKELY and classes(m.group(3)) >= 3 for m in rows) * 2 > len(rows) or (ADMIN.match(match.group(2)) or match.group(2) == ctx["home"]) and judge(match.group(3), False, False) == LIKELY else LOOK, match.group(3)
            lines = [x.strip() for x in text.strip().split("\n")]
            words = lines[0].split()
            if len(lines) == 1 and len(words) == 1 and 6 <= len(words[0]) <= 40 and not re.search(r"^[\w.+\-]+@[\w\-]+\.|[(\[{<]|^\d[\d.:,/\-]*$", words[0]) and not NO_VALUE.search(words[0]) and not HEX.match(words[0]) and not re.search(r"/|^\w+=|\d{4}-\d\d", words[0]):
                kinds = classes(words[0].replace("_", "!"))
                if kinds >= 3 and judge(words[0].replace("_", "!"), False, True) == LIKELY or ctx["name_secret"] and judge(words[0], False, False):
                    yield "password", "nothing else in the file", LIKELY if kinds == 4 or ctx["name_secret"] else LOOK, words[0]
            if len(lines) == 1 and len(words) == 2 and re.match(r"^[A-Za-z_][\w.@\\\-]{1,63}$", words[0]) and judge(words[1], False, True) == LIKELY and re.search(r"\d", words[1]) and not NOT_PAIR.search(words[1]):
                yield "password", "user and password, nothing else in the file", LIKELY, words[1]
            if len(lines) == 2 and len(text) < 200 and re.match(r"^[\w.@\\\-]{2,64}$", lines[0]) and (re.match(r"^\S{6,64}$", lines[1]) and judge(lines[1], False, False) or re.match(r"^[a-z]{3,12}(?: [a-z]{3,12}){3,6}$", lines[1])):
                yield "password", "user and password in two lines", LIKELY if re.search(r"(?i)vpn|auth|login|cred|pass|user", ctx["rel"]) else LOOK, lines[1]

    @staticmethod
    def said(text, ctx):
        """A line of a note, a mail or a chat that tells a login without the word password: `root on that machine is still VALUE`."""
        for line in text[:400000].split("\n"):
            if not 8 <= len(line) <= 600 or LOG_LINE.search(line):
                continue
            for number, pattern in enumerate(SAID):
                for match in pattern.finditer(line):
                    value = re.sub(r"[\"'`“”«»]?[).,;:]{0,3}$", "", match.group(1).strip("\"'`„“”«»*"))
                    if PUBLIC_ID.search(value) or not (6 <= len(value) or number == 7 and len(value) >= 4) or len(value) > 64 or NO_VALUE.search(value) and not (classes(value) == 4 and not re.search(r"[/@(\[{<]", value)) or re.search(r"\w/\w|[=(]|^[a-z][\w\-]*(?:\.[a-z][\w\-]*){2,}$", value) or not re.search(r"\d", value) and not PHRASE.match(value):
                        continue
                    level = judge(value, False, True)
                    if level == LIKELY and (classes(value) >= 3 or entropy(value) > 3.2) or PHRASE.match(value) and number < 4 or number in (0, 1, 2, 4, 6, 7) and (level or classes(value) >= 2) and re.search(r"\d[^\W\d]|[^\W\d_]{4,}\d{2,}", value):
                        yield "password", "login told in a sentence", LIKELY, value

    @staticmethod
    def answers(text):
        """Somebody asks for a password, and one of the next three messages is nothing but one."""
        lines = text[:400000].split("\n")
        chat = "createdDateTime:" in text or "\nts: " in text
        for number, line in enumerate(lines):
            if len(line) < 400 and ASKED.search(line) and (SPEAKER.search(line) or chat):
                said = 0
                for after in lines[number + 1:number + 12]:
                    body = re.sub(r"<[^<>]{1,30}>", " ", re.split(r"(?:^|\s)[^\n]{1,60}?[:>]\s", after, maxsplit=1)[-1]).split()
                    if re.match(r"^(?:id|displayName|createdDateTime|contentType|ts|user|type|date)\b\s*:", after) or not body:
                        continue
                    if not chat and not SPEAKER.search(after):
                        break
                    said += 1
                    if said > 3:
                        break
                    value = body[-1]
                    if len(body) == 1 and ASKED.search(line) and re.match(r"^(?=.{8,40}$)[A-Za-z]{4,}(?:[_\-.!][A-Za-z]+)*[_\-.]?\d{2,6}[!.]*$", value) and not re.match(r"(?i)^(?:it|req|inc|chg|ticket|room|raum|build|version)", value):
                        yield value
                        break
                    if len(body) <= 2 and not re.search(r"[/\u3040-\u9fff]|^sha\d", value) and judge(value, False, True) == LIKELY and classes(value) >= 3 and re.search(r"\d", value) and not NO_VALUE.search(value):
                        yield value
                        break

    @staticmethod
    def typed_at_prompt(text):
        """In a history: a line that is no command, right behind one that asks for a password."""
        lines = [re.sub(r"^: \d+:\d+;|^- cmd: ", "", line).strip() for line in text.split("\n")]
        lines = [line for line in lines if line and not re.match(r"^(?:#\d+|when: \d+)$", line)]
        for before, line in zip(lines, lines[1:]):
            if SPOKEN_TO.match(before) and PHRASE.match(line) and "-" in line:
                yield line
            elif SPOKEN_TO.match(before) and re.match(r"^\S{7,64}$", line) and not re.search(r"^[./~]|=|/", line) and judge(line, False, True) == LIKELY and re.search(r"\d", line) and classes(line) >= 3:
                yield line

    def pairs(self, text, ctx):
        """Lines like `admin / value` in a file that is about logins."""
        found = [m for m in PAIR.finditer(text[:200000]) if PHRASE.match(m.group(2)) or judge(m.group(2), False, True) == LIKELY and not NOT_PAIR.search(m.group(2)) and re.search(r"\d", m.group(2))]
        for match in found[:50]:
            if ID_NAME.search(match.group(1)) or PUBLIC_ID.search(match.group(2)):
                continue
            sure = ctx["name_secret"] or ADMIN.match(match.group(1)) or match.group(1) == ctx["home"] or ASKED.search(text[max(0, match.start() - 160):match.start()])
            if sure or ctx["login_near"]:
                yield "password", "user and password side by side", LIKELY if sure else LOOK, match.group(2)

    # ---- pay, appraisal, account numbers ----

    def cell(self, text):
        """What a heading is about: (pay, review, person, password, number of a person), each 0, 1 weak or 2 strong."""
        low = " ".join(text.lower().split())
        if not low or len(low) > 60:
            return (0, 0, 0, 0, 0)
        w = self.words
        pay = 2 if w["pay_strong"].search(low) else 1 if w["pay_weak"].search(low) else 0
        review = 2 if w["review_strong"].search(low) else 1 if w["review_weak"].search(low) else 0
        person = 2 if w["person_strong"].search(low) else 1 if w["person_weak"].search(low) else 0
        return pay, review, person, 2 if w["password"].search(low) else 0, 2 if w["number_strong"].search(low) else 0

    def table(self, rows, ctx):
        """Finds the heading row, then counts rows that really hold a person and a value."""
        for number, row in enumerate(rows[:25]):
            if not 2 <= sum(1 for c in row if c.strip()) <= 60:
                continue
            marks = [self.cell(c) for c in row]
            if number and any(is_number(c) or re.match(r"^\d{4}-\d\d-\d\d|^\d\d[./]\d\d[./]\d{2,4}$", c.strip()) for c in row):
                continue  # a row with figures or dates is no heading
            for i, c in enumerate(row):
                if marks[i][3] and (len(c.split()) > 3 or HEAD_NO.search(re.split(r"(?i)pass|pwd|pin|kennw", c)[0]) or re.search(r"(?i)reset|forgot|vergessen|expir|chang|policy|locked", c)):
                    marks[i] = marks[i][:3] + (0,) + marks[i][4:]
                elif not marks[i][3] and re.match(r"(?i)^\W*(?:secret|credential|login key|access key)s?\W*$", c):
                    marks[i] = marks[i][:3] + (2,) + marks[i][4:]
            people = [i for i, m in enumerate(marks) if m[2] and not THINGS.search(row[i])]
            if not people:
                people = [i for i, c in enumerate(row) if re.search(r"(?i)^(?:user|login|log-?in|account|host|server|url|site|system|web ?site|device|machine|service|benutzer|gerät|konto|rechner|utilisateur|identifiant|hôte|équipement|usuario|usuário|utente|equipo|gebruiker|ユーザ|サーバ|用户|账号|服务器)", c.strip())]
            if not people:
                continue
            below = rows[number + 1:]
            for index, (kind, col) in enumerate((("pay list", 0), ("appraisal list", 1), ("password list", 3), ("bank or identity numbers", 4))):
                columns = [i for i, m in enumerate(marks) if m[col] and i not in people[:1]]
                if not columns:
                    continue
                good = 0
                for line in below:
                    who = any(i < len(line) and re.search(r"[^\W\d_]{2,}|\d{3,}", line[i]) for i in people)
                    if col == 3:
                        good += who and any(i < len(line) and judge(line[i].strip(), False, False) in (LOOK, LIKELY) for i in columns)
                    else:
                        good += who and any(i < len(line) and (is_number(line[i]) or (col == 1 and re.match(r"^(?:.{2,}|[A-Ea-e])$", line[i].strip()))) for i in columns)
                if col == 4:
                    good = sum(1 for line in below if any(i < len(line) and re.search(r"[^\W\d_]{2,}", line[i]) for i in people)
                               and any(i < len(line) and re.match(r"^(?=(?:.*\d){5})[A-Z0-9][A-Z0-9 .\-/]{6,40}$", line[i].strip()) for i in columns))
                    if good >= 3 or good and len(below) == good:
                        yield kind, "table with people and their numbers", LIKELY if good >= 2 else LOOK, "", good
                    continue
                strength = max(marks[i][col] for i in columns) + max([marks[i][2] for i in people] or [0])
                hashes = sum(1 for line in below if any(i < len(line) and (judge(line[i].strip(), False, False) == "hash" or HEX.match(line[i].strip()) and len(line[i].strip()) in (32, 40, 64)) for i in columns)) if col == 3 else 0
                if hashes:
                    yield "password hash", "table with password hashes", LIKELY, "", hashes
                    continue
                if col == 3:
                    if good:
                        yield "password list" if good >= 3 else "password", "table with a password column", CERTAIN if good >= 3 else LIKELY, "\n".join("".join(r[i] for i in columns if i < len(r)) for r in below[:50]), good
                elif good >= 3 and strength >= 2:
                    level = CERTAIN if strength == 4 and good >= 5 else LIKELY if strength >= 3 or ctx["name_pay"] else LOOK
                    yield kind, "table with people and " + ("pay" if col == 0 else "ratings"), level, "", good
            if any(any(m) for m in marks):
                break

    def tables(self, rows, ctx):
        """By the heading first, then by what the columns hold."""
        for item in self.saved_logins(rows):
            yield item
        for item in self.logins_by_shape(rows):
            yield item
        rows, seen = [row for row in rows if not all(re.match(r"^[\s:\-|=+]*$", cell) for cell in row)], False
        for item in self.table(rows, ctx):
            if item[0].startswith("password") and len(rows) > 3 and ctx["ext"] not in SHEET:
                width = collections.Counter(map(len, rows)).most_common(1)[0]
                if width[1] < 0.8 * len(rows):
                    item = item[:2] + (min(item[2], LOOK),) + item[3:]  # commas in a program or an article, not a table
            seen = seen or item[2] >= LIKELY
            yield item
        if seen:
            return
        for item in self.tables_of_people(rows):
            yield item
            seen = True
        if seen:
            return
        if self.pay_by_shape(rows, ctx):
            yield "pay list", "table with names and amounts", LIKELY, "", len(rows) - 1
            return
        for number, row in enumerate(rows[:25]):
            if not 2 <= sum(1 for c in row if c.strip()) <= 60:
                continue
            below, marks = rows[number + 1:number + 200], [self.cell(c) for c in row]
            if len(below) < 3 or not any(m[0] or m[1] for m in marks) and not any(MARK.match(c.strip()) for x in below[:3] for c in x):
                continue
            names = [i for i in range(len(row)) if not THINGS.search(row[i]) and sum(1 for x in below if i < len(x) and NAME.match(x[i].strip()) and not FIRM.search(x[i])) >= 0.6 * len(below)]
            if not names:
                continue
            amounts = []
            for i, mark in enumerate(marks):
                if mark[0] and i not in names:
                    values = [v for v in (number_of(x[i]) for x in below if i < len(x)) if v is not None]
                    if len(values) >= 3 and statistics.median(values) >= 800:
                        amounts.append(i)
            if amounts:
                yield "pay list", "table with names and amounts", LIKELY if len(amounts) > 1 or max(marks[i][0] for i in amounts) == 2 or any(marks[i][2] for i in names) else LOOK, "", len(below)
            if not amounts and any(sum(1 for x in below if i < len(x) and MARK.match(x[i].strip())) >= 0.6 * len(below) for i in range(len(row)) if i not in names):
                yield "appraisal list", "table with names and judgements", LIKELY, "", len(below)
            reviews = [i for i, mark in enumerate(marks) if mark[1] and i not in names]
            if reviews:
                yield "appraisal list", "table with names and ratings", LIKELY if len(reviews) > 1 or max(marks[i][1] for i in reviews) == 2 or ctx["name_review"] else LOOK, "", len(below)
            return

    @staticmethod
    def logins_by_shape(rows):
        """Host, account, value: three columns that need no heading."""
        logins = [r[i + 2].strip() for r in rows[:200] for i in range(len(r) - 2)
                  if re.match(r"^(?:https?://|(?:\d{1,3}\.){3}\d{1,3}$|[a-z][\w\-]*(?:\.[\w\-]+)+)", r[i].strip()) and re.match(r"^[A-Za-z_][\w.@\\\-]{1,40}$", r[i + 1].strip())
                  and not re.match(r"[a-z][\w\-]*\.[\w.]+$", r[i + 1].strip()) and re.match(r"^\S{6,40}$", r[i + 2].strip())]
        good = [v for v in logins if judge(v, False, False) in (LOOK, LIKELY) and re.search(r"\d", v) and not NO_VALUE.search(v)]
        if len(good) >= 4 and len(good) >= 0.6 * min(len(rows), 200) and len(set(good)) > len(good) // 2 and not any(SERIAL.search("\t".join(r)) for r in rows[:3]):
            yield "password list", "hosts, accounts and values, without a heading", CERTAIN, "\n".join(good[:50]), len(good)

    @staticmethod
    def saved_logins(rows):
        """Tables of a browser: saved passwords and running sessions."""
        heads = [h.strip().lower() for h in rows[0]] if rows else []
        if "password value" in heads and "origin url" in heads and len(rows) > 1:
            yield "password database", "saved in a browser", LIKELY, "", len(rows) - 1
        if "value" in heads and "name" in heads and "host" in heads and ("is secure" in heads or "expiry" in heads):
            name, value = heads.index("name"), heads.index("value")
            for row in rows[1:]:
                if len(row) > max(name, value) and re.search(r"(?i)sess|sid\b|auth|token|jwt|remember|sso", row[name]) and len(row[value]) >= 20 and entropy(row[value]) > 3:
                    yield "token", "running session of a browser", LIKELY, row[value], 1

    def pay_by_shape(self, rows, ctx):
        """A column of names, a column of amounts, and a word for pay in the title above, in the heading or in the file's name."""
        for number, row in enumerate(rows[:6]):
            below = rows[number + 1:number + 200]
            if len(below) < 3 or sum(1 for c in row if c.strip()) < 2:
                continue
            words = " ".join(" ".join(r) for r in rows[:number + 1]).lower()
            if not ctx["name_pay"] and not self.words["pay_strong"].search(words) or AGAINST.search(words):
                return False
            names = [i for i in range(len(row)) if not THINGS.search(row[i]) and sum(1 for x in below if i < len(x) and NAME.match(x[i].strip()) and not FIRM.search(x[i])) >= 0.6 * len(below)]
            for i in range(len(row)):
                values = [v for v in (number_of(x[i]) for x in below if i < len(x)) if v is not None] if names and i not in names else []
                if len(values) >= max(3, 0.6 * len(below)) and statistics.median(values) >= 800 and len(set(values)) > len(values) // 3:
                    return True
            return False
        return False

    def tables_in_text(self, text, ctx):
        """Lines that look like a table. The heading must name a person and a value."""
        lines = text.split("\n", 3000)[:3000]
        for number, line in enumerate(lines[:400]):
            if line.startswith("^") and line.rstrip().endswith("^"):
                line = lines[number] = line.replace("^", "|")  # the heading of a DokuWiki table
            if len(line) > 2000 or not 1 <= len(re.findall(r"[,;\t|]| {2,}", line)) <= 80:
                continue
            low = line.lower()
            ruled = "|" in line and number + 1 < len(lines) and re.match(r"^\s*\|?(?:\s*:?-{2,}:?\s*\|){1,}[\s:|\-]*$", lines[number + 1])  # Markdown
            if ruled:
                yield [[c.strip() for c in row.strip().strip("|").split("|")] for n, row in enumerate(lines[number:number + LIMITS["rows"]]) if n != 1 and "|" in row]
                return
            named = [bool(re.match(r"\W{0,3}(?:\d{1,6}[,;\t| ]+)?" + A_NAME + r"\s*(?:[,;\t|]|\s{2,}|$)", x)) for x in lines[number + 1:number + 7]]
            if not (sum(named) >= 3 and named[0]) and not (self.words["person_strong"].search(low) or self.words["person_weak"].search(low) or LOGIN_NEAR.search(low)):
                continue
            if not (sum(named) >= 3 and named[0]) and not any(self.words[k].search(low) for k in ("pay_strong", "pay_weak", "review_strong", "review_weak", "password", "number_strong")) and not GRADED.search(low) and not GOALS.search(low):
                continue
            mark = max("\t;|,", key=line.count) if re.search(r"[,;\t|]", line) else None
            chunk = lines[number:number + LIMITS["rows"]]
            if ctx["ext"] not in SHEET:  # a table inside a text ends at the first line that is no part of it
                end = next((n for n, x in enumerate(chunk) if n and (not x.strip() or x.count(mark or "  ") * 2 < line.strip().count(mark or "  "))), len(chunk))
                chunk = chunk[:end] if end >= 2 else chunk
            if mark:
                try:
                    yield [[c.strip() for c in row] for row in csv.reader(chunk, delimiter=mark)]
                except csv.Error:
                    continue
            else:
                yield [re.split(r"\s{2,}", row.strip()) for row in chunk]
            return

    def personal(self, text, low, ctx):
        """Letters, payslips and appraisal forms: several signs together, never one word alone."""
        w = self.words
        has = {k: any(word in low for word in self.plain[k]) for k in ("pay_strong", "pay_weak", "review_strong")}
        if not any(has.values()):
            return
        strong = {m.group(0) for m in w["pay_strong"].finditer(low)} if has["pay_strong"] else set()
        if not strong and not has["review_strong"] and not LETTER.search(low):
            return
        against = len(set(AGAINST.findall(low)))
        person = bool(PERSON.search(text))
        if strong or (has["pay_weak"] and w["pay_weak"].search(low) and LETTER.search(low)):
            near = False
            for match in list(itertools.islice(w["pay_strong"].finditer(low), 60)) + list(itertools.islice(w["pay_weak"].finditer(low), 60)):
                if AMOUNT.search(low[max(0, match.start() - 120):match.end() + 160]):
                    near = True
                    break
            slip = len(set(SLIP.findall(low)))
            letter = len(set(LETTER.findall(low)))
            score = 2 * near + 2 * person + min(letter, 2) + min(slip, 3) + min(len(strong), 2) - 2 * min(against, 3) + (1 if ctx["name_pay"] else 0)
            if near and person and score >= 6:
                yield "pay data of one person", "letter or payslip", CERTAIN if score >= 8 else LIKELY, "", 1
            elif near and score >= 4 and (person or not GENERAL_PAY.search(low)) and not re.search(r"(?m)^\W?<\w{1,20}>[;,\t]", text):
                yield "pay data of one person", "letter or payslip", LOOK, "", 1
        strong = {m.group(0) for m in w["review_strong"].finditer(low)} if has["review_strong"] else set()
        if strong:
            weak = {m.group(0) for m in w["review_weak"].finditer(low)}
            rated = bool(RATED.search(low))
            score = min(len(strong), 2) + min(len(weak), 4) + 2 * person + rated - 2 * min(against, 3) + (1 if ctx["name_review"] else 0)
            if about_a_thing(text, low):
                person, score = False, min(score, 5)
            if person and score >= 6:
                yield "appraisal of one person", "appraisal form or letter", CERTAIN if score >= 8 and rated else LIKELY, "", 1
            elif score >= 5:
                yield "appraisal of one person", "appraisal form or letter", LOOK, "", 1

    def more_personal(self, text, low, ctx):
        best = 0
        for item in self.personal(text, low, ctx):
            best = max(best, item[2])
            yield item
        for item in self.lists_in_words(text, low, ctx):
            yield item
        against = len(set(AGAINST.findall(low)))
        slip = {m.strip() for m in SLIP.findall(low)}
        if best < LIKELY and len(slip) >= 3 and not against and len(AMOUNT.findall(low)) >= 3 and self.words["pay_strong"].search(low):
            yield "pay data of one person", "payslip", LIKELY, "", 1
        lines = {m.group(1) for m in LINE_PAY.finditer(text[:20000])}
        if len(lines) >= 3 and not against and re.search(r"(?<![a-z])(?:lpa|ctc|increments?|hikes?|raise|salary|salaries|bonus|lakhs?|gehalt)(?![a-z])", low):
            yield "pay list", "names with amounts, line by line", LIKELY, "", len(lines)
        w, person = self.words, bool(PERSON.search(text))
        head = bool(ONE_NAME.search(text[:4000]))
        if best < LIKELY and not against and len(text) < 20000 and not about_a_thing(text, low):
            strong = {m.group(0) for m in w["review_strong"].finditer(low)}
            weak = {m.group(0) for m in w["review_weak"].finditer(low)}
            rated = bool(RATED.search(low)) or bool(re.search(r"rating (?:of [^\n.]{2,60} )?(?:is|was|from|moved)?[^\n]{0,20}\b[1-5]\b", low))
            if person and strong and (len(strong) + len(weak) >= 3 or rated and len(strong) + len(weak) >= 2):
                yield "appraisal of one person", "note or letter about a person's work", LIKELY, "", 1
            elif (person or head) and len(weak) >= 3 and rated:
                yield "appraisal of one person", "note or letter about a person's work", LIKELY if len(weak) >= 4 or head and re.search(r"\bhr\b|promotion|\bpip\b", low) else LOOK, "", 1
        found = re.findall(r"\b[A-Z]{4}0[A-Z0-9]{6}\b", text)
        if len(found) >= 3 and re.search(r"ifsc", low):
            yield "bank or identity numbers", "Indian bank accounts", LIKELY, "", len(found)

    def lists_in_words(self, text, low, ctx):
        """People and amounts, or people and judgements, line by line, without any table."""
        against = AGAINST.search(low)
        if self.words["pay_strong"].search(low) or re.search(PAY_TALK, low):
            head = next((n for n, line in enumerate(low.split("\n")[:40]) if self.words["person_strong"].search(line) and self.words["pay_strong"].search(line)), None)
            if head is not None and not against:
                rows = [line for line in text.split("\n")[head + 1:head + 200] if re.match(r"^\W{0,4}[^\W\d_][^\n]{2,80}?\s(?:\d{1,3}(?:[,.]\d{2,3})+|\d{4,9})(?:[.,]\d\d)?\s*$", line)]
                if len(rows) >= 4:
                    yield "pay list", "names with amounts, line by line", LIKELY, "", len(rows)
            people = {m.group(1) for m in TALK_LINE.finditer(text[:20000])}
            if len(people) >= 2 and not against:
                yield "pay list", "talk about the pay of several people", LIKELY if re.search(PAY_TALK, low) else LOOK, "", len(people)
            if len(NAME_AMOUNTS.findall(text[:20000])) >= 5 and not against and (self.words["pay_strong"].search(low[:1500]) or ctx["name_pay"]):
                yield "pay list", "names with amounts, line by line", LIKELY, "", 5
        steps = STEPS.findall(text[:20000])
        if len(steps) >= 4 and sum(float(a.replace(",", ".")) < float(b.replace(",", ".")) for _, a, b in steps) * 5 >= 4 * len(steps):
            yield "pay list", "names with an old and a new amount", LIKELY if ctx["name_pay"] or len(steps) >= 5 else LOOK, "", len(steps)
        if len(text) < 60000 and MOVED.search(text) and not against:
            yield "pay data of one person", "talk about one person's pay", LIKELY, "", 1
        pays = re.findall(r"(?m)^[\w ]{0,20}(?:salary|gehalt|salaire|ctc|base_pay|compensation|wage)[\w ]{0,20}: \d{4,8}(?:\.\d+)?$", low)
        if len(pays) >= 3 and len(re.findall(r"(?m)^[\w ]{0,12}(?:name|email|employee)[\w ]{0,12}: \S", low)) >= 3:
            yield "pay list", "export of a personnel system", LIKELY, "", len(pays)
        workers = {m.group(1) for m in WORK_LINE.finditer(text[:20000]) if re.search(WORK, m.group(2)) and not FIRM.search(m.group(1)) and not THINGS.search(m.group(1))}
        if len(workers) >= 3 and not against:
            yield "appraisal list", "names with judgements, line by line", LIKELY, "", len(workers)
        for part in ([text] if len(text) < 1500 else re.split(r"\n\s*\n", text[:20000])) if len(text) < 20000 and re.search(WORK, text) and not against else []:
            if len(part) < 1500 and ABOUT.search(part) and re.search(WORK, part) and re.search(r"(?i)\brating|promot|\bPIP\b|appraisal|performance|beurteilung|befördert|évaluation|abmahnung|leistung|ascenso|amonestación|avertissement|probation|warning letter|\breference\b", part):
                yield "appraisal of one person", "remark about a person's work", LIKELY, "", 1
                break
        first_lines = " ".join(text[:300].split("\n")[:4]).lower()
        if ctx["name_review"] or self.words["review_strong"].search(first_lines) or re.search(r"\b(?:panel|calibration|ratings?|bell curve|performance|low performers?|high potentials?)\b", first_lines):
            people = {m.group(1) for m in SAID_LINE.finditer(text[:20000]) if (self.words["review_weak"].search(m.group(2).lower()) or JUDGED.search(m.group(2))) and not FIRM.search(m.group(1))}
            if len(people) >= 2 and not against:
                yield "appraisal list", "names with judgements, line by line", LIKELY, "", len(people)

    @staticmethod
    def tables_of_people(rows):
        """Lists that need no heading: the columns prove each other. A name, and what a stranger should not know about it."""
        rows = [row for row in rows[:400] if sum(1 for c in row if c.strip()) >= 3]
        if len(rows) < 4:
            return
        head, below = [c.strip() for c in rows[0]], rows[1:]
        width = max(len(row) for row in rows)
        if width > 40:
            return
        columns = [[row[i].strip() if i < len(row) else "" for row in below] for i in range(width)]
        share = lambda column, test: sum(1 for c in column if test(c)) / float(len(column))  # noqa: E731
        names = [i for i, c in enumerate(columns) if not (i < len(head) and THINGS.search(head[i])) and share(c, lambda v: NAME.match(v) and not FIRM.search(v)) >= 0.7]
        if not names:
            return
        figures = {i: [number_of(v) for v in c] for i, c in enumerate(columns) if i not in names and share(c, is_number) >= 0.7}
        dates = [i for i, c in enumerate(columns) if share(c, lambda v: bool(A_DATE.match(v))) >= 0.6]
        for old in figures:
            for new in figures:
                pairs = [(a, b) for a, b in zip(figures[old], figures[new]) if a and b is not None]
                if old == new or len(pairs) < 3 or statistics.median(a for a, _ in pairs) < 300:
                    continue
                for third in figures:
                    if third in (old, new):
                        continue
                    trios = [(a, b, c) for a, b, c in zip(figures[old], figures[new], figures[third]) if a and b is not None and c is not None]
                    if len(trios) < 3:
                        continue
                    raised = sum(1 for a, b, c in trios if 0.8 <= b / a <= 1.6 and abs((b / a - 1) * 100 - c) <= 0.7)
                    paid = sum(1 for a, b, c in trios if 0 <= c <= 3 and abs(a * c - b) <= max(2.0, a * 0.02))
                    if raised >= 0.8 * len(trios) and any(c for _, _, c in trios):
                        yield "pay list", "names with an old and a new amount", CERTAIN, "", len(trios)
                        return
                    if paid >= 0.8 * len(trios) and len({c for _, _, c in trios}) > 1:
                        yield "pay list", "names with a target and a payment", LIKELY, "", len(trios)
                        return
                if old < new and OLD.search(head[old] if old < len(head) else "") and NEW.search(head[new] if new < len(head) else "") and sum(1 for a, b in pairs if 0.8 <= b / a <= 1.6) >= 0.8 * len(pairs):
                    yield "pay list", "names with an old and a new amount", LIKELY, "", len(pairs)
                    return
        for i, column in enumerate(columns):
            if i not in names and dates and share([c for c in column if c] or [""], lambda v: len(v) < 60 and bool(ILL.search(v))) >= 0.4 and share(column, bool) >= 0.3:
                yield "private data of people", "names with days of sickness", LIKELY, "", len(below)
                return
        words = " | ".join(head).lower()
        if (dates or re.search(r"\d", " ".join(below[0]))) and len(set(m.group(0) for m in HOME.finditer(words))) >= 2:
            yield "private data of people", "home address, date of birth or family", LIKELY, "", len(below)

    @staticmethod
    def matters(text, ctx):
        """One sentence is enough: a person by name, and sickness, a warning, a dismissal or the pay."""
        if TEMPLATE.search(text[:3000]):
            return
        found, general = {}, AGAINST.search(text[:8000].lower())
        for how, level, pattern in MATTERS:
            if general and how.startswith("pay"):
                continue
            for match in itertools.islice(pattern.finditer(text), 50):
                start, end = text.rfind("\n", 0, match.start()) + 1, (text.find("\n", match.end()) + 1 or len(text) + 1) - 1
                line = text[start:end]
                if not 12 <= len(line) <= 800:
                    continue
                part = next((p for p in re.split(r"(?<=[a-zà-ÿ)][.!?]) (?=[A-ZÀ-Ý])", line) if match.group(0) in p), line)
                if A_PERSON(part, line):
                    kind = "pay data of one person" if how.startswith("pay") else "private data of people"
                    found[kind, how] = level
                    break
        letter = re.search(r"(?im)^[ \t>]*(?:dear|sehr geehrte\S*|liebe[rs]?|hallo|hi|hello|cher|chère|madame|monsieur|estimad[oa]|gentile)\b[^\n]{2,60}$", text[:3000])
        if letter and TO_YOU.search(text[:8000]) and not AGAINST.search(text[:8000].lower()):
            found["private data of people", "letter with a warning or the end of a contract"] = LIKELY
        for (kind, how), level in found.items():
            yield kind, how, level, "", 1

    @staticmethod
    def slip(text, low):
        """A payslip with few fields: the title, a name, and amounts line by line."""
        title = re.search(r"\b(?:pay ?slip|salary slip|pay ?stub|(?:gehalts|lohn|entgelt|verdienst)abrechnung|bulletin de (?:paie|salaire)|nómina|recibo de (?:salário|nómina)|busta paga|cedolino|loonstrook|salarisstrook|lönespecifikation|lönebesked|lønseddel|recibo de vencimento|folha de pagamento|holerite|contracheque|pasek (?:płacowy|wynagrodzenia)|odcinek (?:płacowy|wypłaty))\b", low[:600])
        amounts = re.findall(r"(?m)^[ \t]*[^\W\d_][^\n\d]{2,40}?[ \t:]+[\-+]?\d{1,3}(?:[.,' ]?\d{3})*[.,]\d\d\s*(?:€|EUR|USD|GBP|INR|CHF)?[ \t]*$", text[:6000])
        amounts = amounts or [m for m in re.findall(r"(?m)^[ \t]*[^\W\d_][^\n\d]{2,40}?[ \t:]+(\d{1,3}(?:[.,' ]\d{3})+)[ \t]*(?:€|[A-Z]{3}|kr|zł)?[ \t]*$", text[:6000])]
        if title and len(amounts) >= 3 and re.search(A_NAME, text[title.end():title.end() + 2000]):
            yield "pay data of one person", "payslip", CERTAIN if len(amounts) >= 4 else LIKELY, "", 1

    def numbers(self, text, low):
        """Bank and identity numbers that pass their own check digits."""
        ibans = {re.sub(r"\s", "", m.group(0)) for m in IBAN.finditer(text)}
        ibans = {v for v in ibans if iban_ok(v)}
        if ibans:
            yield "bank or identity numbers", "IBAN with a valid check number", LIKELY if len(ibans) >= 3 or OWN_ACCOUNT.search(text) else LOOK, "", len(ibans)
        batch = re.findall(r"(?m)^6[23]\d\d{9}[ \w]{17}\d{10}", text)
        if batch and re.search(r"(?m)^5\d{3}|^101 ", text):
            yield "bank or identity numbers", "file for a bank with payments to people", LIKELY, "", len(batch)
        members = len(re.findall(r"(?m)^\d{12}#~#[^#\n]{3,60}#~#\d", text))
        if members >= 2:
            yield "bank or identity numbers", "file for a provident fund with wages", LIKELY, "", members
        if re.search(r"aadha?ar|uidai|आधार", low):
            found = {re.sub(r"\D", "", m.group(0)) for m in AADHAAR.finditer(text)}
            found = {v for v in found if verhoeff_ok(v)}
            if found:
                yield "bank or identity numbers", "Aadhaar number with a valid check digit", LIKELY, "", len(found)
        if re.search(r"(?<![a-z])pan(?![a-z])", low):
            found = set(PAN.findall(text))
            if found:
                yield "bank or identity numbers", "Indian tax number (PAN)", LIKELY if len(found) >= 3 or "name" in low else LOOK, "", len(found)
        if CARD_WORD.search(low):
            found = {re.sub(r"\D", "", m.group(0)) for m in CARD.finditer(text)}
            found = {v for v in found if luhn_ok(v) and len(set(v)) > 4}
            if found:
                yield "bank or identity numbers", "payment card with a valid check digit", LIKELY if len(found) >= 2 or re.search(r"cvv|cvc|exp", low) else LOOK, "", len(found)
        for name, trigger, pattern, test in NATIONAL:
            if re.search(trigger, low):
                found = {v for v in (re.sub(r"[\s./\-]", "", m.group(0)).upper() for m in pattern.finditer(text)) if test(v)}
                if found:
                    yield "bank or identity numbers", name, LIKELY, "", len(found)

    # ---- one file ----

    def text(self, text, ctx, tables=()):
        found = collections.OrderedDict()
        sample = is_sample(text, ctx)

        def add(kind, rule, level, value="", count=1):
            if not level:
                return
            if ctx["package"]:
                level = LOOK if level == CERTAIN and rule not in ("private key", "PuTTY key") else 0
            elif ctx["example"] or sample and kind != "private key" or ctx["tests"] and level < CERTAIN:
                level = min(level, LOOK)
            if level:
                spot = found.setdefault((kind, rule), {"level": 0, "count": 0, "values": set()})
                spot["level"] = max(spot["level"], level)
                spot["count"] += count
                if value and level >= LIKELY and len(spot["values"]) < 50:
                    spot["values"].add(hmac.new(self.key, value.encode("utf-8", "replace"), hashlib.sha256).digest())
        for item in self.secrets(text, ctx):
            add(*item)
        if ctx["loose"]:
            ctx["login_near"] = bool(LOGIN_NEAR.search(text[:400]))
            for item in self.pairs(text, ctx):
                add(*item)
        if (ctx["loose"] or ctx["ext"] in ARCHIVE) and not any(k.startswith("password") and spot["level"] >= LIKELY for (k, _), spot in found.items()):
            for item in logins_in_words(text, ctx):
                add(*item)
        if ctx["ext"] == "tex":
            for item in self.secrets(re.sub(r"\\(?:verb|lstinline)(\W)([^\n]*?)\1|\\(?:texttt|textbf|emph|code)\{([^{}\n]*)\}", lambda m: m.group(2) or m.group(3) or "", text), ctx):
                add(*item)
        if not ctx["code"]:
            text = text[:LIMITS["letter_chars"]]  # letters are short, and a table has its heading at the top
            text, empty = BLANK.subn("", text)
            if empty >= 2:  # a form that nobody has filled in: its questions say nothing about a person
                text = re.sub(r"(?m)^[^\n:]{1,60}:[ \t]*$|^[^\n]{0,30}\b(?i:form|formular|bogen|formulaire|formulario)\b[^\n]{0,20}$", "", text)
            low = text.lower()
            for item in list(self.matters(text, ctx)) + list(self.slip(text, low)) if len(text) < 60000 else []:
                add(*item)
            for rows in list(tables) + list(self.tables_in_text(text, ctx)):
                for item in self.tables(rows, ctx):
                    add(*item)
            for item in self.more_personal(text, low, ctx):
                add(*item)
            for item in self.numbers(text, low):
                add(*item)
            self.people(text, low, ctx, tables, found, add)
        elif len(text) < 400000:
            for item in pay_in_code(text, ctx):
                add(*item)
        return found

    def people(self, text, low, ctx, tables, found, add):
        """The rules that start from a person. They speak only where the older ones have not named the same thing already."""
        def open_still(kind):
            return not any(k.startswith(kind) and spot["level"] >= LIKELY for (k, _), spot in found.items())
        if open_still("pay"):
            for item in itertools.chain(pay_of_people(text, low, ctx), pay_in_records(text, low, ctx)):
                add(*item)
            for item in pay_told(text, low, ctx, people_in(NOT_SUBJECT.sub("", text[:4000]), 40)) if open_still("pay") else ():
                add(*item)
        if open_still("appraisal"):
            for rows in list(tables) + list(self.tables_in_text(text, ctx)):
                for item in judged_table([r for r in rows if any(c.strip() for c in r)]) if len(rows) > 3 else ():
                    add(*item)
            for item in work_of_people(text, low, ctx) if open_still("appraisal") else ():
                add(*item)


def lines_with_option(text):
    done = -1
    for hit in PASS_OPTION.finditer(text):
        begin = text.rfind("\n", 0, hit.start()) + 1
        if begin > done:
            done = begin
            end = text.find("\n", hit.end())
            yield text[begin:min(end if end > 0 else len(text), begin + 1000)]

def places(number, pattern, text, low):
    if number == 1:
        for line in lines_with_option(text):
            yield from pattern.finditer(line)
    elif [("setenv" in text or "ENV" in text or "export" in text or "declare" in text), True, "echo" in text and "|" in text, "conn" in low and "@" in text, "(" in text and ("onnect" in text or "database" in text or "ogin" in text or "uthenticate" in text or "redential" in text or "PlainAuth" in text or "mysqli" in text), "createuser" in low, " -" in text, "-pass" in low, "rootpw" in low][number]:
        yield from pattern.finditer(text)

# ---- who can read it ---------------------------------------------------------------------------------------------
def acl_names(path):
    """Named users and groups with read access in a POSIX access list. None if there is no list."""
    try:
        raw = os.getxattr(path, "system.posix_acl_access", follow_symlinks=False)
    except (OSError, AttributeError):
        return None
    entries = [(int.from_bytes(raw[i:i + 2], "little"), int.from_bytes(raw[i + 2:i + 4], "little")) for i in range(4, len(raw) - 7, 8)]
    mask = next((perm for tag, perm in entries if tag == 0x10), 7)
    return sum(1 for tag, perm in entries if tag in (0x02, 0x08) and perm & mask & 4)

def reach(item, path):
    """Who else can read it. Asked only about files that this account, a stranger, has just read."""
    if item.mode & 0o004 and all(mode & 0o001 for mode, _ in item.way):
        return "everyone"
    names = acl_names(path)
    if item.mode & 0o044 and not names:
        groups = {item.gid} if not item.mode & 0o004 else set()
        groups |= {gid for mode, gid in item.way if not mode & 0o001}
        if len(groups) == 1:
            return "the group " + group_name(groups.pop())
        return "members of the groups " + " and ".join(sorted(map(group_name, groups)))
    return "others, through an access list"


# ---- one file -------------------------------------------------------------------------------------------------------
LOOSE = set(""" txt md org rst log text eml msg docx doc odt pdf rtf csv xlsx xls ods note notes cfg conf ini html htm bak old sql pptx one prn out ldif tsv json jsonl mbox adoc wiki tex lst orig""".split(" "))
TELLING = set(" env cfg conf ini sh csh ksh bash tcl yaml yml json xml properties tf tfvars tfstate ps1 bat sql pem key ppk ovpn txt md toml ipynb".split(" "))


class TooSlow(Exception):
    """The file took longer than its time. Not a GiveUp, so that no inner step can swallow it."""


def context(scan, rel):
    """What the name alone says about a file. It decides what is read first."""
    name = rel.rsplit("/", 1)[-1]
    ext = name.rsplit(".", 1)[-1].lower() if "." in name[1:] else ""
    words = " ".join(NAME_PARTS.findall(name)).lower()
    if name.startswith(".env"):
        ext = "env"
    code = ext in CODE
    return {
        "rel": rel, "home": rel.split("/")[0], "ext": ext, "code": code, "package": bool(PACKAGE.search(rel)), "example": bool(EXAMPLE.search(rel) or (code or ext in ("md", "rst", "adoc", "gz")) and EXAMPLE_CODE.search(rel)), "tests": ext in ("json", "yaml", "yml", "xml") and bool(EXAMPLE_CODE.search(rel)), "words_file": bool(WORDS_FILE.search(rel)),
        "name_secret": bool(NAME_SECRET.search(words)), "pgpass": name.lower().startswith((".pgpass", "pgpass")),
        "name_pay": bool(scan.words["pay_strong"].search(words) or re.search(r"\b(?:increments?|hikes?|bonus|compensation|offer letter|form 16)\b", words)),
        "name_review": bool(scan.words["review_strong"].search(words) or re.search(r"\b(?:ratings?|bell curve|pip|review)\b", words)),
        "loose": ext in LOOSE or "/.git/objects/" in rel or not code and ext.endswith("~"),
    }


def is_packed(head):
    """Files that make sense only as a whole."""
    return head[:4] == b"PK\3\4" or head[:5] == b"%PDF-" or head[:8] == b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" or head[:16] == b"SQLite format 3\0" or head[257:262] == b"ustar"


def is_stream(head):
    return head[:2] == b"\x1f\x8b" or head[:3] == b"BZh" or head[:6] == b"\xfd7zXZ\0"


def is_kerberos(head):
    return head[:3] == b"\x05\x02\0" or head[:4] == b"\x05\x04\0\x0c"


def is_other(head, rel):
    """Pictures, programs and the like: bytes that mean nothing here."""
    if b"\0" not in head or is_kerberos(head) or is_packed(head) or is_stream(head) or head[:2] in (b"\xff\xfe", b"\xfe\xff") or head[:5] == b"b0VIM":
        return False
    return "/.git/objects/" not in rel and head[1:20:2].count(0) < 8


def found_in(scan, raw, ctx):
    """What is in the bytes of one file: {(kind, how): {level, count, values}}."""
    head = raw[:300]
    store = re.search(rb"\((?:\d+:)?(protected-|shadowed-)?private-key\b", head)
    if store:  # one key of GnuPG
        return {("private key with passphrase", "GnuPG key"): {"level": LOOK, "count": 1, "values": set()}} if store.group(1) else {("private key", "GnuPG key"): {"level": CERTAIN, "count": 1, "values": set()}}
    if is_kerberos(head) and len(raw) > 30:
        ticket = head[1:2] == b"\x04"
        return {("Kerberos key file", "running Kerberos login" if ticket else "file type"): {"level": LIKELY, "count": 1, "values": set()}}
    if is_other(head, ctx["rel"]):
        raise GiveUp("picture, program or other binary data")
    plain = not is_packed(head) and not is_stream(head) and head[:2] not in (b"\xff\xfe", b"\xfe\xff") and "/.git/objects/" not in ctx["rel"]
    if plain and not ((ctx["loose"] or ctx["ext"] in CONFIG) and len(raw) <= 65536) and not ctx["pgpass"] and not scan.trigger.search(raw.lower()):
        return {}
    before = sum(SKIPPED.values())
    texts, tables = parts_of(raw, ctx["rel"].rsplit("/", 1)[-1], ctx)
    found = scan.text("\n".join(texts + ["\n".join("\t".join(r) for t in tables for r in t)])[:LIMITS["text_bytes"] * 4], ctx, tables)
    if sum(SKIPPED.values()) > before and not found:
        raise GiveUp("parts of a packed file were not read")
    return found


def found_by_name(ctx, size):
    """Files whose kind is known without a look inside."""
    if ctx["ext"] in KEYFILE and size:
        return {(KEYFILE[ctx["ext"]], "file type"): {"level": LIKELY if ctx["ext"] == "keytab" else LOOK, "count": 1, "values": set()}}
    if re.search(r"(?:^|/)\.(?:vnc|config/tigervnc)/passwd$", ctx["rel"]) and size in (8, 16):
        return {("password", "VNC password file"): {"level": LIKELY, "count": 1, "values": set()}}
    return {}


def named_only(ctx):
    """A file that could not be read, with a name that says enough to look at it by hand."""
    if ctx["ext"] in SHEET | PAPER | {""} and (ctx["name_pay"] or ctx["name_review"] or ctx["name_secret"]) and not ctx["package"] and not ctx["example"]:
        kind = "password list" if ctx["name_secret"] else "pay list" if ctx["name_pay"] else "appraisal list"
        return {(kind, "file name only"): {"level": LOOK, "count": 1, "values": set()}}
    return {}


def rows_of(found, rel):
    return [{"place": printable(rel), "kind": kind, "how": how, "sure": SURE[spot["level"]], "count": spot["count"], "_same": sorted(spot["values"])} for (kind, how), spot in found.items()]


def judge_bytes(scan, rel, raw, whole=True):
    """For places that let everybody in: the bytes of one file were fetched elsewhere. Returns (rows, reason why it was not read)."""
    ctx, reason = context(scan, rel), None
    found = found_by_name(ctx, len(raw))
    if not found:
        try:
            if not whole and is_packed(raw[:300]):
                raise GiveUp("larger than the limit")
            found = found_in(scan, raw, ctx)
        except GiveUp as err:
            reason, found = str(err), named_only(ctx)
        except (MemoryError, RecursionError):
            reason, found = "needs too much memory", named_only(ctx)
    return rows_of(found, rel), reason


def printable(text):
    """Names can hold line breaks, escape sequences or a password. JSON output escapes the first two."""
    text = os.fsencode(text).decode("utf-8", "replace")
    return "/".join(re.sub(r"[^\s_\-.,;()\[\]=]{6,}", lambda m: "[hidden]" if classes(m.group(0)) == 4 else m.group(0), part) for part in text.split("/"))


# ---- one area -------------------------------------------------------------------------------------------------------
class Item:
    """One file, by name, size and rights only."""
    __slots__ = ("rel", "score", "mode", "uid", "gid", "size", "blocks", "mtime", "dev", "ino", "links", "way", "turn")

    def __init__(self, rel, st, way):
        self.rel, self.way, self.mode, self.uid, self.gid = rel, way, st.st_mode, st.st_uid, st.st_gid
        self.size, self.blocks, self.mtime, self.dev, self.ino, self.links = st.st_size, st.st_blocks, st.st_mtime, st.st_dev, st.st_ino, st.st_nlink
        self.score = self.turn = 0


class Area:
    def __init__(self, top, words=None, own=False):
        self.own = own
        self.top, self.scan = os.path.realpath(top), Scan(words)
        self.device = os.lstat(self.top).st_dev
        self.folders = collections.OrderedDict()

    def open_dir(self, rel):
        """Step by step from the top, never through a symbolic link."""
        fd = open_quiet(self.top, None, os.O_DIRECTORY)
        for part in [p for p in rel.split("/") if p]:
            try:
                deeper = open_quiet(part, fd, os.O_DIRECTORY)
            finally:
                os.close(fd)
            fd = deeper
        return fd

    def folder(self, rel):
        """Keeps the last 200 folders open, so that files of one folder do not cost a walk from the top each."""
        if rel not in self.folders:
            self.folders[rel] = self.open_dir(rel)
            if len(self.folders) > 200:
                os.close(self.folders.popitem(last=False)[1])
        self.folders.move_to_end(rel)
        return self.folders[rel]

    def walk(self, home, why, until=float("inf")):
        """Every ordinary file below one home, by name only. A home can be on a file system of its own, folders in it cannot."""
        stack, waiting, device = [(home, ())], 0, None
        while stack:
            rel, way = stack.pop()
            waiting -= len(rel)
            try:
                fd = self.open_dir(rel)
            except OSError as err:
                why["folder: no permission" if err.errno in (errno.EACCES, errno.EPERM) else "folder: gone or not a folder"] += 1
                continue
            try:
                here = os.fstat(fd)
                device = device or here.st_dev
                way = way + ((here.st_mode, here.st_gid),)
                if here.st_dev != device or len(way) > LIMITS["depth"]:
                    why["folder too deep" if here.st_dev == device else "folder on another file system"] += 1
                    continue
                with os.scandir("/proc/self/fd/%d" % fd) as entries:
                    for entry in entries:
                        if time.monotonic() > until:
                            why[NAMES_CUT] += 1
                            return
                        path = rel + "/" + entry.name
                        try:
                            st = entry.stat(follow_symlinks=False)
                        except OSError:
                            why["gone"] += 1
                            continue
                        if stat.S_ISDIR(st.st_mode):
                            if entry.name in SKIP_DIRS:
                                why["snapshot folder"] += 1
                            elif waiting > LIMITS["names_home_bytes"]:
                                why["folder not entered, too many wait"] += 1
                            else:
                                stack.append((path, way))
                                waiting += len(path)
                        elif stat.S_ISREG(st.st_mode):
                            yield Item(path, st, way)
                        else:
                            why["link" if stat.S_ISLNK(st.st_mode) else "device, pipe or socket"] += 1
            except OSError:
                why["folder: could not be read"] += 1
            finally:
                os.close(fd)

    def names_of(self, home, seconds=float("inf")):
        """Step 1 for one home: names, sizes and rights of all files. Returns the best ones, how many there are, and what was left out."""
        why, items, count, size, letters = collections.Counter(), [], 0, 0, 0
        for item in self.walk(home, why, time.monotonic() + seconds):
            count, size = count + 1, size + item.size
            ctx = context(self.scan, item.rel)
            if item.uid == os.geteuid() and not self.own:
                why["belongs to the account that looks"] += 1
            elif ctx["ext"] in BINARY:
                why["picture, program or other binary data"] += 1
            elif not item.size:
                why["empty"] += 1
            else:
                item.score = first(ctx, item)
                items.append(item)
                letters += len(item.rel)
                if len(items) > 2 * LIMITS["names_home"] or letters > 2 * LIMITS["names_home_bytes"]:
                    why["more files than are remembered"] += self.shorten(items)
                    letters = sum(len(item.rel) for item in items)
        why["more files than are remembered"] += self.shorten(items)
        for turn, item in enumerate(items):
            item.turn = turn
        return items, count, size, +why

    @staticmethod
    def shorten(items):
        items.sort(key=lambda item: (-item.score, item.rel))
        return cut_off(items, LIMITS["names_home"], LIMITS["names_home_bytes"])

    def look(self, item):
        """Step 2 for one file. Returns (rows, reason why it was not read)."""
        folder, name = item.rel.rsplit("/", 1)
        ctx, reason = context(self.scan, item.rel), None
        signal.setitimer(signal.ITIMER_REAL, LIMITS["file_seconds"])
        try:
            found = found_by_name(ctx, item.size)
            if not found:
                if item.size > 65536 and item.blocks * 512 < item.size // 8:
                    raise GiveUp("stored offline, or mostly empty")
                fd = open_file(name, self.folder(folder), item)
                try:
                    found = self.contents(fd, item, ctx)
                finally:
                    if hasattr(os, "posix_fadvise"):
                        os.posix_fadvise(fd, 0, 0, os.POSIX_FADV_DONTNEED)  # do not push the server's own data out of memory
                    os.close(fd)
        except GiveUp as err:
            reason = str(err)
        except TooSlow:
            reason = "took longer than the limit"
        except (MemoryError, RecursionError):
            reason = "needs too much memory"
        except OSError as err:
            reason = "no permission" if err.errno in (errno.EACCES, errno.EPERM) else "could not be read"
        except Exception:  # noqa: BLE001 - the message could hold a piece of the file, so nobody gets it
            reason = "this program stumbled over it"
        finally:
            signal.setitimer(signal.ITIMER_REAL, 0)
        if reason == "no permission":
            return [], reason
        rows = rows_of(named_only(ctx) if reason else found, item.rel)
        if rows:
            more = {"owner": user_name(item.uid), "readable_by": reach(item, os.path.join(self.top, item.rel)), "changed": datetime.date.fromtimestamp(max(0, item.mtime)).isoformat()}
            for row in rows:
                row.update(more)
        return rows, reason

    def contents(self, fd, item, ctx):
        head = os.pread(fd, 300, 0)
        if is_packed(head) and item.size > LIMITS["document_bytes"]:
            raise GiveUp("larger than the limit")
        if is_other(head, item.rel) and b"private-key" not in head:
            raise GiveUp("picture, program or other binary data")
        limit = LIMITS["document_bytes"] if is_packed(head) else LIMITS["text_bytes"] * (4 if is_stream(head) else 1)
        return found_in(self.scan, read_part(fd, item.size, limit, 0 if is_packed(head) else LIMITS["tail_bytes"]), ctx)


def cut_off(items, most, letters):
    """Keeps the first ones, up to a number and an amount of letters. Returns how many went."""
    keep = 0
    for item in items[:most]:
        letters -= len(item.rel)
        if letters < 0:
            break
        keep += 1
    over = len(items) - keep
    del items[keep:]
    return over


def first(ctx, item):
    """The order of work. Higher comes first."""
    score = named_score(ctx, item.rel, item.size)
    if item.mode & 0o004 and all(mode & 0o001 for mode, _ in item.way):
        return score + 20
    return score + (8 if item.mode & 0o040 else 0)


def named_score(ctx, rel, size):
    """What name and size alone say about it."""
    score, ext = 0, ctx["ext"]
    if ext in KEYFILE or rel.split("/", 1)[-1] in KNOWN or HISTORY.search(rel):
        score += 100
    if ctx["name_secret"] or ctx["name_pay"] or ctx["name_review"]:
        score += 50 if ext in SHEET | PAPER or not ctx["code"] else 10
    score += 15 if ext in TELLING else 12 if ext in SHEET | PAPER else 0
    score += 10 if size <= 65536 else 4 if size <= 1 << 20 else -20
    return score - (40 if ctx["package"] else 0)


def user_name(uid, known={}):  # noqa: B006 - remembered on purpose
    if uid not in known:
        try:
            known[uid] = pwd.getpwuid(uid).pw_name
        except KeyError:
            known[uid] = str(uid)
    return known[uid]


# ---- workers --------------------------------------------------------------------------------------------------------
def stop_file(*_):
    raise TooSlow


def work(area, link, others):
    """A worker cannot write a file of any size to disk, cannot dump its memory, has a memory limit and the lowest priority."""
    for other in others:
        other.close()
    signal.signal(signal.SIGALRM, stop_file)
    signal.signal(signal.SIGINT, signal.SIG_IGN)
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_AS, (LIMITS["memory_bytes"], LIMITS["memory_bytes"]))
    os.dup2(os.open(os.devnull, os.O_WRONLY), 2)  # an error message could hold a piece of a file
    os.nice(19)
    while True:
        try:
            kind, job = link.recv()
        except EOFError:
            os._exit(0)
        if kind == "names":
            link.send(area.names_of(*job))
        else:
            began, before = time.monotonic(), COUNT["bytes"]
            out = [area.look(item) for item in job]
            link.send((out, COUNT["bytes"] - before, (time.monotonic() - began) / len(job)))


class Workers:
    """Hands out work, not faster than the brake allows. When a worker dies over a job, its files are tried once more, one by one.
    A worker that hangs, for example on a file system that no longer answers, is ended."""

    def __init__(self, area, count, say):
        self.area, self.say, self.links = area, say, {}
        self.context = multiprocessing.get_context("fork")
        for _ in range(count):
            self.start()

    def start(self):
        ours, theirs = self.context.Pipe()
        process = self.context.Process(target=work, args=(self.area, theirs, [ours] + list(self.links)), daemon=True)
        process.start()
        theirs.close()
        self.links[ours] = process

    def run(self, jobs, wait=lambda job: 0.0, until=float("inf")):
        """Yields (job, answer). The answer is None when a worker died over it."""
        jobs, busy, ends = collections.deque(jobs), {}, {}
        while (jobs or busy) and time.monotonic() < until:
            pause = 1.0
            for link in [link for link in self.links if link not in busy]:
                if not jobs:
                    break
                pause = wait(jobs[0])
                if pause > 0:
                    break
                busy[link] = kind, what = jobs.popleft()
                ends[link] = time.monotonic() + 30 + (what[1] if kind == "names" else 2 * LIMITS["file_seconds"] * len(what))
                link.send(busy[link])
            for link in [link for link in busy if time.monotonic() > ends[link]]:
                os.kill(self.links[link].pid, signal.SIGKILL)  # its pipe closes, and that is seen below
            for link in multiprocessing.connection.wait(list(busy), min(max(pause, 0.01), 1.0)) if busy else [time.sleep(min(pause, 1.0))][:0]:
                job = busy.pop(link)
                try:
                    yield job, link.recv()
                except (EOFError, OSError):
                    self.links.pop(link).join(5)
                    link.close()
                    self.start()
                    kind, what = job
                    if kind == "look" and len(what) > 1:
                        jobs.extendleft(("look", [item]) for item in what)
                    else:
                        yield job, None
            self.say()
        for link in busy:  # the time is over: whoever still works would answer into the next step
            os.kill(self.links[link].pid, signal.SIGKILL)
            self.links.pop(link).join(5)
            link.close()
            self.start()

    def stop(self):
        for link, process in self.links.items():
            os.kill(process.pid, signal.SIGKILL)
            process.join(5)
            link.close()


class Brake:
    """Counts what was handed out. Slows down when the files take longer to open than at the start: then somebody else needs the disks."""

    def __init__(self, files, size):
        self.files, self.size, self.began, self.due, self.times = files, size, time.monotonic(), 0.0, []

    def wait(self, job):
        ahead = self.began + self.due - time.monotonic()
        if ahead <= 0:
            if ahead < -1:
                self.began -= ahead + 1  # an idle time is not saved up
            strain = 1.0
            if len(self.times) >= 40:
                strain = max(1.0, statistics.median(self.times[-10:]) / max(statistics.median(self.times[:20]), 0.002) / 2)
            self.due += strain * max(len(job[1]) / self.files, sum(min(i.size, LIMITS["document_bytes"]) for i in job[1]) / self.size)
        return ahead

    def took(self, seconds):
        self.times.append(seconds)
        if len(self.times) > 200:
            del self.times[20:100]


# ---- the program ------------------------------------------------------------------------------------------------------
NAMES_CUT = "home with more names than its time allowed"
NOT_READ = {"this program stumbled over it", "folder not entered, too many wait", "no permission", "could not be read", "larger than the limit", "stored offline, or mostly empty", "protected with a password", "took longer than the limit", "needs too much memory",
            "unpacks to more than the limit", "damaged or unknown packed file", "PDF is damaged or protected with a password", "PDF, and pdftotext is missing or too slow", "PDF without text, probably scanned",
            "changed while it was looked at", "document with its own entities", "damaged document", "too many parts", "parts of a packed file were not read", "a worker ended over it", "more files than are remembered"}
STRONG = {1: "CAP_DAC_OVERRIDE", 2: "CAP_DAC_READ_SEARCH", 0: "CAP_CHOWN", 3: "CAP_FOWNER", 7: "CAP_SETUID", 6: "CAP_SETGID", 19: "CAP_SYS_PTRACE", 21: "CAP_SYS_ADMIN"}


class Refused(Exception):
    """The program does not start. The text says why."""


def settings(path):
    """Whoever writes this file decides where the program looks. So it has to belong to root, or to the account that starts it."""
    try:
        with open(path, encoding="utf-8") as file:
            st = os.fstat(file.fileno())
            if st.st_uid not in (0, os.geteuid()) or st.st_mode & 0o022:
                raise Refused("%s can be changed by others" % path)
            given = json.load(file)
    except (OSError, ValueError) as err:
        raise Refused("%s cannot be read: %s" % (path, getattr(err, "strerror", None) or "no valid JSON"))
    kinds = {"areas": list, "leave_out": list, "seconds": int, "workers": int, "files_second": int, "words": dict, "own_files": bool}
    if not isinstance(given, dict) or any(not isinstance(value, kinds.get(key, ())) for key, value in given.items()) or not given.get("areas"):
        raise Refused("%s: known are %s, and `areas` is needed" % (path, ", ".join(sorted(kinds))))
    return given


def refuse_power():
    """What this account can open must be what every colleague can open. Root would open closed files too."""
    if 0 in (os.getuid(), os.geteuid()):
        raise Refused("this has to run as an ordinary account, not as root")
    with open("/proc/self/status") as file:
        rights = int(re.search(r"(?m)^CapEff:\s*([0-9a-f]+)", file.read()).group(1), 16)
    if any(rights >> bit & 1 for bit in STRONG):
        raise Refused("this account may open closed files (%s)" % ", ".join(name for bit, name in STRONG.items() if rights >> bit & 1))


def home_open(mode):
    """What strangers can do with the home folder itself."""
    return "change" if mode & 0o002 and mode & 0o001 and not mode & 0o1000 else "list" if mode & 0o005 == 0o005 else "enter" if mode & 0o001 else ""


def scan_area(area, given, out):
    began, spoke = time.monotonic(), [0.0, 0, 0]
    until = began + min(given.get("seconds", 14400), 86400)
    leave_out, why = set(given.get("leave_out", [])) | SKIP_DIRS, collections.Counter()

    def write(what, **more):
        if "place" in more and len(more["place"]) > LIMITS["place_chars"]:
            more["place"] = more["place"][:LIMITS["place_chars"] * 2 // 3] + " [...] " + more["place"][-LIMITS["place_chars"] // 3:]
        out.write(json.dumps(dict(more, type=what), ensure_ascii=True, sort_keys=True) + "\n")
        out.flush()

    def say():
        if time.monotonic() - spoke[0] > 5:
            spoke[0] = time.monotonic()
            write("alive", looked=spoke[1], of=spoke[2])  # also notices that nobody listens any more

    homes, states = [], collections.Counter()
    for entry in os.scandir(area.top):
        if entry.name in leave_out:
            why["left out by the administrator" if entry.name not in SKIP_DIRS else "snapshot folder"] += 1
        elif entry.is_dir(follow_symlinks=False):
            homes.append(entry.name)
            state = home_open(entry.stat(follow_symlinks=False).st_mode)
            states[state or "closed"] += 1
            if state in ("change", "list"):
                write("home", place=printable(entry.name), others_can=state)
    random.SystemRandom().shuffle(homes)  # no name comes first, when the time runs out
    write("start", version=VERSION, area=area.top, account=user_name(os.geteuid()), groups=sorted(group_name(g) for g in set(os.getgroups()) | {os.getegid()}), homes=len(homes))
    workers, items, named, size_named, read, homes_named, letters = Workers(area, min(max(given.get("workers", 2), 1), 8), say), [], 0, 0, 0, 0, 0
    try:
        whole = until - began
        for job, answer in workers.run([("names", (home, max(LIMITS["home_least"], whole * LIMITS["home_share"]))) for home in homes], until=began + whole * 0.7):
            if answer is None:
                write("home", place=printable(job[1][0]), not_read="its names could not be listed")
                continue
            homes_named += 1
            if answer[3][NAMES_CUT]:
                write("home", place=printable(job[1][0]), not_read="it has more names than its share of the time allowed, so a part was left out")
            items += answer[0]
            named, size_named = named + answer[1], size_named + answer[2]
            why.update(answer[3])
            letters += sum(len(item.rel) for item in answer[0])
            if len(items) > 2 * LIMITS["names_all"] or letters > 2 * LIMITS["names_all_bytes"]:
                items.sort(key=lambda item: (item.turn, -item.score))  # the best ones of each home, and not all of one
                why["more files than are remembered"] += cut_off(items, LIMITS["names_all"], LIMITS["names_all_bytes"])
                letters = sum(len(item.rel) for item in items)
        items.sort(key=lambda item: (-item.score, item.turn))  # in turns over all homes
        seen, once = set(), []
        for item in items:
            if item.links > 1 and (item.dev, item.ino) in seen:
                why["second name of the same file"] += 1
                continue
            seen.add((item.dev, item.ino) if item.links > 1 else None)
            once.append(item)
        spoke[2] = len(once)
        brake, places, rows = Brake(min(max(given.get("files_second", LIMITS["files_second"]), 1), 100000), LIMITS["bytes_second"] * max(1, given.get("files_second", 0) // LIMITS["files_second"])), collections.defaultdict(int), []
        for job, answer in workers.run([("look", once[i:i + 25]) for i in range(0, len(once), 25)], brake.wait, until):
            spoke[1] += len(job[1])
            if answer is None:
                why["a worker ended over it"] += 1
                continue
            brake.took(answer[2])
            read += answer[1]
            for found, reason in answer[0]:
                why.update([reason] if reason else [])
                for mark in {mark for row in found for mark in row["_same"]}:
                    places[mark] += 1  # in how many files, not how often
                rows += found
    finally:
        workers.stop()
    turns, listed = collections.Counter(), []
    for row in sorted(rows, key=lambda row: list(SURE.values()).index(row["sure"])):
        turns[row["place"].split("/", 1)[0]] += 1
        listed.append((turns[row["place"].split("/", 1)[0]], len(listed), row))
    for home, number in turns.items():
        if number > LIMITS["home_rows"]:
            write("home", place=home, not_read="only the first %d of %d findings are listed" % (LIMITS["home_rows"], number))
    rows = [row for turn, _, row in sorted(listed, key=lambda one: one[:2]) if turn <= LIMITS["home_rows"]]  # in turns over all homes
    for row in rows:
        same = max([places[mark] for mark in row.pop("_same")] or [1])
        if same > 1:
            row["same_secret_in"] = same
        write("found", **row)
    write("end", files_named=named, bytes_named=size_named, files_looked_at=spoke[1], files_waiting=len(once) - spoke[1], bytes_read=read, files_not_readable=sum(n for r, n in why.items() if r in NOT_READ),
          left_out=dict(why.most_common()), homes=homes_named, homes_not_read=len(homes) - homes_named, home_folders=dict(states), seconds=round(time.monotonic() - began), rows=len(rows), time_was_over=time.monotonic() >= until)
    return len(rows)


def group_name(gid):
    try:
        return grp.getgrgid(gid).gr_name
    except KeyError:
        return str(gid)


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("area")
    parser.add_argument("--check", action="store_true", help="only say whether it could run")
    parser.add_argument("--settings", default=SETTINGS, help="default: " + SETTINGS)
    args = parser.parse_args()
    os.umask(0o077)
    try:
        given = settings(args.settings)
        refuse_power()
        if args.area not in given["areas"] or not re.match(r"^/[^/]", args.area):
            raise Refused("%s is not one of the areas that the administrator allows" % args.area)
        if not os.path.isdir(args.area) or os.path.realpath(args.area) != args.area.rstrip("/"):
            raise Refused("%s is no folder, or a link" % args.area)
        os.listdir(args.area)
        area = Area(args.area, {kind: [str(word) for word in words] for kind, words in given.get("words", {}).items() if kind in WORDS}, given.get("own_files", False))
    except (Refused, OSError) as err:
        print(err, file=sys.stderr)
        return 78
    alone = open(args.settings)  # closed with the program. Only root and this account can read it, so nobody else can hold it
    try:
        fcntl.flock(alone, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        print("another look with this account is still running", file=sys.stderr)
        return 75
    if args.check:
        print(json.dumps({"type": "ready", "version": VERSION, "area": args.area, "pdf": any(os.access(os.path.join(p, "pdftotext"), os.X_OK) for p in os.environ.get("PATH", "/usr/bin:/bin").split(":"))}, sort_keys=True))
        return 0
    syslog.openlog("usvaf-homes", syslog.LOG_PID, syslog.LOG_AUTHPRIV)
    syslog.syslog(syslog.LOG_NOTICE, "looks for loose passwords and pay data in %s, started by %s from %s" % (args.area, user_name(os.getuid()), os.environ.get("SSH_CONNECTION", "this computer").split(" ")[0]))
    try:
        count = scan_area(area, given, sys.stdout)
    except BrokenPipeError:
        os.dup2(os.open(os.devnull, os.O_WRONLY), 1)  # nobody listens any more: stop, and say so in the log of this server
        syslog.syslog(syslog.LOG_NOTICE, "stopped, because the connection ended")
        return 74
    syslog.syslog(syslog.LOG_NOTICE, "finished %s with %d places" % (args.area, count))
    return 0


if __name__ == "__main__":
    sys.exit(main())
