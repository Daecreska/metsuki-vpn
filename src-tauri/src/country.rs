use fancy_regex::Regex;
use once_cell::sync::Lazy;
use std::collections::HashSet;

pub static BLOCKED_AI_COUNTRIES: Lazy<HashSet<&'static str>> = Lazy::new(|| {
    ["RU", "BY", "CN", "HK", "MO", "IR", "KP", "SY", "CU", "AF", "VE", "MM"]
        .into_iter()
        .collect()
});

pub fn is_service_blocked_country(service: &str, code: &str) -> bool {
    if code.is_empty() {
        return false;
    }
    let sanctioned = matches!(code, "RU" | "BY" | "CN" | "IR" | "KP" | "SY" | "CU");
    match service {
        "gemini" => sanctioned,
        "aistudio" => sanctioned || matches!(code, "HK" | "MO" | "MM"),
        "chatgpt" => sanctioned || matches!(code, "HK" | "MO" | "VE"),
        "claude" => sanctioned || matches!(code, "HK" | "MO" | "AF" | "VE" | "MM"),
        _ => false,
    }
}

pub fn country_tier_score(code: &str) -> i32 {
    if matches!(
        code,
        "PL" | "LT" | "LV" | "EE" | "FI" | "SE" | "DE" | "NL" | "CZ" | "AT" | "NO" | "DK"
    ) {
        45
    } else if matches!(
        code,
        "GB" | "FR" | "CH" | "BE" | "IE" | "ES" | "IT" | "RO" | "HU" | "SK" | "BG" | "MD" | "PT" | "GR"
    ) {
        28
    } else if matches!(code, "US" | "CA" | "JP" | "SG" | "KR" | "AU" | "TW" | "NZ") {
        14
    } else {
        0
    }
}

struct CountryRule {
    code: &'static str,
    flag: &'static str,
    code_re: Regex,
    word_re: Regex,
}

fn compile_rule(code: &'static str, flag: &'static str, code_pat: &str, word_pat: &str) -> CountryRule {
    CountryRule {
        code,
        flag,
        code_re: Regex::new(code_pat).expect("valid country code regex"),
        word_re: Regex::new(&format!("(?i){word_pat}")).expect("valid country word regex"),
    }
}

static COUNTRY_RULES: Lazy<Vec<CountryRule>> = Lazy::new(|| {
    vec![
        compile_rule("DE", "🇩🇪", r"🇩🇪|(?:^|[^A-Za-z])(?:DE|GER)(?=$|[^A-Za-z])", r"german|герман|frankfurt|франкфурт|berlin|munich|falkenstein|nuremberg|dusseldorf|hetzner"),
        compile_rule("NL", "🇳🇱", r"🇳🇱|(?:^|[^A-Za-z])(?:NL|NLD)(?=$|[^A-Za-z])", r"nether|holland|нидерланд|голланд|amster|амстердам|haarlem|rotterdam"),
        compile_rule("PL", "🇵🇱", r"🇵🇱|(?:^|[^A-Za-z])(?:PL|POL)(?=$|[^A-Za-z])", r"poland|польш|warsaw|варшав|gdansk|krakow|wroclaw"),
        compile_rule("FI", "🇫🇮", r"🇫🇮|(?:^|[^A-Za-z])(?:FI|FIN)(?=$|[^A-Za-z])", r"finland|финлянд|helsinki|хельсинки|espoo|tampere"),
        compile_rule("LT", "🇱🇹", r"🇱🇹|(?:^|[^A-Za-z])(?:LT|LTU)(?=$|[^A-Za-z])", r"lithuania|литв|vilnius|вильнюс|kaunas"),
        compile_rule("LV", "🇱🇻", r"🇱🇻|(?:^|[^A-Za-z])(?:LV|LVA)(?=$|[^A-Za-z])", r"latvia|латв|riga|рига"),
        compile_rule("EE", "🇪🇪", r"🇪🇪|(?:^|[^A-Za-z])(?:EE|EST)(?=$|[^A-Za-z])", r"estonia|эстон|tallinn|таллин"),
        compile_rule("SE", "🇸🇪", r"🇸🇪|(?:^|[^A-Za-z])(?:SE|SWE)(?=$|[^A-Za-z])", r"sweden|швец|stockholm|стокгольм|malmo"),
        compile_rule("GB", "🇬🇧", r"🇬🇧|(?:^|[^A-Za-z])(?:GB|UK|GBR)(?=$|[^A-Za-z])", r"united.?kingdom|britain|england|великобрит|британ|англи|london|лондон|manchester"),
        compile_rule("FR", "🇫🇷", r"🇫🇷|(?:^|[^A-Za-z])(?:FR|FRA)(?=$|[^A-Za-z])", r"france|франц|paris|париж|marseille|strasbourg|roubaix|gravelines"),
        compile_rule("CH", "🇨🇭", r"🇨🇭|(?:^|[^A-Za-z])(?:CH|CHE)(?=$|[^A-Za-z])", r"switz|швейцар|zurich|цюрих|geneva|basel"),
        compile_rule("US", "🇺🇸", r"🇺🇸|(?:^|[^A-Za-z])(?:US|USA)(?=$|[^A-Za-z])", r"united.?states|america|сша|америк|new.?york|ashburn|dallas|los.?angeles|miami|seattle|chicago|atlanta|silicon.?valley|virginia|phoenix"),
        compile_rule("CA", "🇨🇦", r"🇨🇦|(?:^|[^A-Za-z])(?:CA|CAN)(?=$|[^A-Za-z])", r"canada|канад|toronto|торонто|montreal|vancouver"),
        compile_rule("CZ", "🇨🇿", r"🇨🇿|(?:^|[^A-Za-z])(?:CZ|CZE)(?=$|[^A-Za-z])", r"czech|чехи|prague|прага|praha"),
        compile_rule("AT", "🇦🇹", r"🇦🇹|(?:^|[\[\(【|•·_\-])(?:AT|AUT)(?:[\]\)】|•·_\-\d]|$)", r"austria|австр|vienna|вена|wien"),
        compile_rule("NO", "🇳🇴", r"🇳🇴|(?:^|[\[\(【|•·_\-])(?:NO|NOR)(?:[\]\)】|•·_\-\d]|$)", r"norway|норвег|oslo|осло"),
        compile_rule("DK", "🇩🇰", r"🇩🇰|(?:^|[^A-Za-z])(?:DK|DNK)(?=$|[^A-Za-z])", r"denmark|дани|copenhagen|копенгаген"),
        compile_rule("BE", "🇧🇪", r"🇧🇪|(?:^|[^A-Za-z])(?:BE|BEL)(?=$|[^A-Za-z])", r"belgium|бельг|brussels|брюссель"),
        compile_rule("IE", "🇮🇪", r"🇮🇪|(?:^|[^A-Za-z])(?:IE|IRL)(?=$|[^A-Za-z])", r"ireland|ирланд|dublin|дублин"),
        compile_rule("ES", "🇪🇸", r"🇪🇸|(?:^|[^A-Za-z])(?:ES|ESP)(?=$|[^A-Za-z])", r"spain|испан|madrid|мадрид|barcelona"),
        compile_rule("IT", "🇮🇹", r"🇮🇹|(?:^|[\[\(【|•·_\-])(?:IT|ITA)(?:[\]\)】|•·_\-\d]|$)", r"italy|итал|milan|милан|rome|рим|turin"),
        compile_rule("PT", "🇵🇹", r"🇵🇹|(?:^|[^A-Za-z])(?:PT|PRT)(?=$|[^A-Za-z])", r"portugal|португал|lisbon|лиссабон"),
        compile_rule("GR", "🇬🇷", r"🇬🇷|(?:^|[^A-Za-z])(?:GR|GRC)(?=$|[^A-Za-z])", r"greece|грец|athens|афины"),
        compile_rule("RO", "🇷🇴", r"🇷🇴|(?:^|[^A-Za-z])(?:RO|ROU)(?=$|[^A-Za-z])", r"romania|румын|bucharest|бухарест"),
        compile_rule("HU", "🇭🇺", r"🇭🇺|(?:^|[^A-Za-z])(?:HU|HUN)(?=$|[^A-Za-z])", r"hungary|венгр|budapest|будапешт"),
        compile_rule("SK", "🇸🇰", r"🇸🇰|(?:^|[^A-Za-z])(?:SK|SVK)(?=$|[^A-Za-z])", r"slovakia|словак|bratislava|братислав"),
        compile_rule("BG", "🇧🇬", r"🇧🇬|(?:^|[^A-Za-z])(?:BG|BGR)(?=$|[^A-Za-z])", r"bulgaria|болгар|sofia|софия"),
        compile_rule("MD", "🇲🇩", r"🇲🇩|(?:^|[^A-Za-z])(?:MD|MDA)(?=$|[^A-Za-z])", r"moldova|молдов|молдав|chisinau|кишин"),
        compile_rule("LU", "🇱🇺", r"🇱🇺|(?:^|[^A-Za-z])(?:LU|LUX)(?=$|[^A-Za-z])", r"luxembourg|люксембург"),
        compile_rule("IS", "🇮🇸", r"🇮🇸|(?:^|[\[\(【|•·_\-])(?:IS|ISL)(?:[\]\)】|•·_\-\d]|$)", r"iceland|исланд|reykjavik"),
        compile_rule("CY", "🇨🇾", r"🇨🇾|(?:^|[^A-Za-z])(?:CY|CYP)(?=$|[^A-Za-z])", r"cyprus|кипр|limassol|nicosia"),
        compile_rule("RS", "🇷🇸", r"🇷🇸|(?:^|[^A-Za-z])(?:RS|SRB)(?=$|[^A-Za-z])", r"serbia|серб|belgrade|белград"),
        compile_rule("HR", "🇭🇷", r"🇭🇷|(?:^|[^A-Za-z])(?:HR|HRV)(?=$|[^A-Za-z])", r"croatia|хорват|zagreb"),
        compile_rule("SI", "🇸🇮", r"🇸🇮|(?:^|[^A-Za-z])(?:SI|SVN)(?=$|[^A-Za-z])", r"slovenia|словен|ljubljana"),
        compile_rule("SG", "🇸🇬", r"🇸🇬|(?:^|[^A-Za-z])(?:SG|SGP)(?=$|[^A-Za-z])", r"singapore|сингапур"),
        compile_rule("JP", "🇯🇵", r"🇯🇵|(?:^|[^A-Za-z])(?:JP|JPN)(?=$|[^A-Za-z])", r"japan|япон|tokyo|токио|osaka"),
        compile_rule("KR", "🇰🇷", r"🇰🇷|(?:^|[^A-Za-z])(?:KR|KOR)(?=$|[^A-Za-z])", r"korea|коре|seoul|сеул"),
        compile_rule("TW", "🇹🇼", r"🇹🇼|(?:^|[^A-Za-z])(?:TW|TWN)(?=$|[^A-Za-z])", r"taiwan|тайван|taipei|тайбэ"),
        compile_rule("AU", "🇦🇺", r"🇦🇺|(?:^|[^A-Za-z])(?:AU|AUS)(?=$|[^A-Za-z])", r"australia|австрал|sydney|сидней|melbourne"),
        compile_rule("NZ", "🇳🇿", r"🇳🇿|(?:^|[^A-Za-z])(?:NZ|NZL)(?=$|[^A-Za-z])", r"new.?zealand|зеланд|auckland"),
        compile_rule("UA", "🇺🇦", r"🇺🇦|(?:^|[^A-Za-z])(?:UA|UKR)(?=$|[^A-Za-z])", r"ukraine|украин|kyiv|kiev|киев|kharkiv|lviv|odessa"),
        compile_rule("TR", "🇹🇷", r"🇹🇷|(?:^|[^A-Za-z])(?:TR|TUR)(?=$|[^A-Za-z])", r"turkey|turkiye|турц|istanbul|стамбул|ankara|izmir"),
        compile_rule("AE", "🇦🇪", r"🇦🇪|(?:^|[^A-Za-z])(?:AE|UAE)(?=$|[^A-Za-z])", r"dubai|emirates|дуба|оаэ"),
        compile_rule("IL", "🇮🇱", r"🇮🇱|(?:^|[^A-Za-z])(?:IL|ISR)(?=$|[^A-Za-z])", r"israel|израил|tel.?aviv"),
        compile_rule("BR", "🇧🇷", r"🇧🇷|(?:^|[^A-Za-z])(?:BR|BRA)(?=$|[^A-Za-z])", r"brazil|бразил|sao.?paulo"),
        compile_rule("KZ", "🇰🇿", r"🇰🇿|(?:^|[^A-Za-z])(?:KZ|KAZ)(?=$|[^A-Za-z])", r"kazakh|казахст|almaty|astana|алмат|астан"),
        compile_rule("AM", "🇦🇲", r"🇦🇲|(?:^|[\[\(【|•·_\-])(?:AM|ARM)(?:[\]\)】|•·_\-\d]|$)", r"armenia|армен|ереван|yerevan"),
        compile_rule("GE", "🇬🇪", r"🇬🇪|(?:^|[^A-Za-z])(?:GE|GEO)(?=$|[^A-Za-z])", r"georgia|груз|тбилис|tbilisi"),
        compile_rule("AZ", "🇦🇿", r"🇦🇿|(?:^|[^A-Za-z])(?:AZ|AZE)(?=$|[^A-Za-z])", r"azerbaijan|азербайдж|baku|баку"),
        compile_rule("UZ", "🇺🇿", r"🇺🇿|(?:^|[^A-Za-z])(?:UZ|UZB)(?=$|[^A-Za-z])", r"uzbek|узбек|tashkent|ташкент"),
        compile_rule("IN", "🇮🇳", r"🇮🇳|(?:^|[\[\(【|•·_\-])(?:IN|IND)(?:[\]\)】|•·_\-\d]|$)", r"india|инди|mumbai|bangalore|delhi"),
        compile_rule("RU", "🇷🇺", r"🇷🇺|(?:^|[\[\(【|•·_\-])(?:RU|RUS)(?:[\]\)】|•·_\-\d]|$)", r"russia|росси|moscow|moskva|москв|saint.?petersburg|petersburg|петербург|питер|\bspb\b|novosibirsk|ekaterinburg|yekaterinburg|kazan|samara|vladivostok|krasnodar|sochi|rostov"),
        compile_rule("BY", "🇧🇾", r"🇧🇾|(?:^|[\[\(【|•·_\-])(?:BY|BLR)(?:[\]\)】|•·_\-\d]|$)", r"belarus|беларус|белорус|minsk|минск|brest|gomel|grodno"),
        compile_rule("CN", "🇨🇳", r"🇨🇳|(?:^|[^A-Za-z])(?:CN|CHN)(?=$|[^A-Za-z])", r"china|кита|beijing|shanghai|shenzhen|guangzhou|hangzhou|chengdu"),
        compile_rule("HK", "🇭🇰", r"🇭🇰|(?:^|[^A-Za-z])(?:HK|HKG)(?=$|[^A-Za-z])", r"hong.?kong|hongkong|гонконг"),
        compile_rule("MO", "🇲🇴", r"🇲🇴|(?:^|[^A-Za-z])(?:MO|MAC)(?=$|[^A-Za-z])", r"macau|macao|макао"),
        compile_rule("IR", "🇮🇷", r"🇮🇷|(?:^|[^A-Za-z])(?:IR|IRN)(?=$|[^A-Za-z])", r"iran|иран|tehran|isfahan|shiraz"),
    ]
});

static STRIP_URLS_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(?i)https?://\S+|t\.me/\S+|@\S+|[\u0600-\u06FF\u0750-\u077F\u08A0-\u08FF\uFB50-\uFDFF\uFE70-\uFEFF]+").unwrap()
});
static RU_AUDIENCE_ONLY_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(?i)(?:black[_\-\s]*(?:vless|ss\+?all)[_\-\s]*rus|for[_\-\s]*ru(?:s|ssia)?|bypass[_\-\s]*ru(?:s|ssia)?|ru[_\-\s]*bypass|(?:^|[\[\(\|#_\-\s])rus(?:[\]\)\s_\-\d]|$))").unwrap()
});
static RU_PHYSICAL_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(?i)🇷🇺|russia|росси|moscow|moskva|москв|saint.?petersburg|petersburg|петербург|питер|\bspb\b|novosibirsk|ekaterinburg|yekaterinburg|kazan|samara|vladivostok|krasnodar|sochi|rostov").unwrap()
});
static RU_CODE_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"(?:^|[\[\(【|•·_\-])RU(?:[\]\)】|•·_\-\d]|$)").unwrap());
static TLD_COUNTRY_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"\.(de|nl|pl|fi|ee|lv|lt|se|fr|ch|cz|at|no|dk|be|ie|es|it|pt|gr|ro|hu|sk|bg|md|lu|is|cy|rs|hr|si|sg|jp|kr|tw|au|nz|ua|tr|ae|il|br|kz|am|ge|az|uz|in|ru|by|cn|hk|ir)$").unwrap()
});

pub fn detect_country_from_label(name: &str, address: &str) -> String {
    for rule in COUNTRY_RULES.iter() {
        if rule.code == "RU" {
            continue;
        }
        if !rule.flag.is_empty() && name.contains(rule.flag) {
            return rule.code.to_string();
        }
    }

    let cleaned = STRIP_URLS_RE.replace_all(name, " ").trim().to_string();

    for rule in COUNTRY_RULES.iter() {
        if rule.code == "RU" {
            continue;
        }
        if rule.word_re.is_match(&cleaned).unwrap_or(false) {
            return rule.code.to_string();
        }
    }

    for rule in COUNTRY_RULES.iter() {
        if rule.code == "RU" {
            continue;
        }
        if rule.code_re.is_match(&cleaned).unwrap_or(false) {
            return rule.code.to_string();
        }
    }

    let host = address.trim().to_ascii_lowercase();
    if let Ok(Some(caps)) = TLD_COUNTRY_RE.captures(&host) {
        if let Some(m) = caps.get(1) {
            return m.as_str().to_ascii_uppercase();
        }
    }

    let audience_only = RU_AUDIENCE_ONLY_RE.is_match(&cleaned).unwrap_or(false);
    if !audience_only
        && (RU_PHYSICAL_RE.is_match(&cleaned).unwrap_or(false)
            || RU_CODE_RE.is_match(&cleaned).unwrap_or(false))
    {
        return "RU".to_string();
    }

    "WW".to_string()
}
