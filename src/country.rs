use std::collections::BTreeSet;
use std::fmt;
use std::str::FromStr;

use serde::Serialize;

use crate::error::{AppError, Result};

const DEFAULT_DENY: &[&str] = &[
    "AF", "BA", "CF", "CD", "IN", "LY", "ML", "MM", "NI", "SO", "SS", "SD", "VE", "IR", "IQ", "LB",
    "CU", "KP", "PS", "RU", "SY", "VN", "ID",
];
const ISO_CODES: &str = "AD AE AF AG AI AL AM AO AQ AR AS AT AU AW AX AZ BA BB BD BE BF BG BH BI BJ BL BM BN BO BQ BR BS BT BV BW BY BZ CA CC CD CF CG CH CI CK CL CM CN CO CR CU CV CW CX CY CZ DE DJ DK DM DO DZ EC EE EG EH ER ES ET FI FJ FK FM FO FR GA GB GD GE GF GG GH GI GL GM GN GP GQ GR GS GT GU GW GY HK HM HN HR HT HU ID IE IL IM IN IO IQ IR IS IT JE JM JO JP KE KG KH KI KM KN KP KR KW KY KZ LA LB LC LI LK LR LS LT LU LV LY MA MC MD ME MF MG MH MK ML MM MN MO MP MQ MR MS MT MU MV MW MX MY MZ NA NC NE NF NG NI NL NO NP NR NU NZ OM PA PE PF PG PH PK PL PM PN PR PS PT PW PY QA RE RO RS RU RW SA SB SC SD SE SG SH SI SJ SK SL SM SN SO SR SS ST SV SX SY SZ TC TD TF TG TH TJ TK TL TM TN TO TR TT TV TW TZ UA UG UM US UY UZ VA VC VE VG VI VN VU WF WS YE YT ZA ZM ZW";

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
pub struct CountryCode(String);

impl CountryCode {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for CountryCode {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl FromStr for CountryCode {
    type Err = AppError;

    fn from_str(input: &str) -> Result<Self> {
        let code = input.trim().to_ascii_uppercase();
        let valid_shape = code.len() == 2 && code.bytes().all(|byte| byte.is_ascii_uppercase());
        if !valid_shape || !ISO_CODES.split(' ').any(|candidate| candidate == code) {
            return Err(AppError::Config(format!(
                "kode negara '{input}' bukan ISO 3166-1 alpha-2 yang valid"
            )));
        }
        Ok(Self(code))
    }
}

#[derive(Clone, Debug)]
pub struct CountryPolicy {
    allowed: Option<BTreeSet<CountryCode>>,
    random: bool,
    pub seed: Option<u64>,
}

impl CountryPolicy {
    pub fn new(spec: Option<&str>) -> Result<Self> {
        let mut allowed = BTreeSet::new();
        let mut random = false;
        if let Some(spec) = spec {
            for part in spec.split(',') {
                if part.trim().eq_ignore_ascii_case("random") {
                    random = true;
                } else {
                    allowed.insert(part.parse()?);
                }
            }
        }
        if random && !allowed.is_empty() {
            return Err(AppError::Config(
                "negara random tidak boleh dicampur kode manual".to_owned(),
            ));
        }
        Ok(Self {
            allowed: (!random && spec.is_some()).then_some(allowed),
            random,
            seed: None,
        })
    }

    #[cfg(test)]
    pub fn with_seed(mut self, seed: u64) -> Self {
        self.seed = Some(seed);
        self
    }

    pub fn allows(&self, country: &CountryCode) -> bool {
        if let Some(allowed) = &self.allowed {
            return allowed.contains(country);
        }
        !is_default_denied(country)
    }

    pub const fn is_random(&self) -> bool {
        self.random
    }

    /// Daftar negara yang diminta eksplisit (allow-list). `None` berarti tidak ada
    /// allow-list (mode bebas/random). Dipakai kanal kandidat ber-metadata untuk
    /// mempersempit suplai sebelum probe; keputusan eligibility tetap di geo probe.
    pub fn explicit_countries(&self) -> Option<&BTreeSet<CountryCode>> {
        self.allowed.as_ref()
    }

    pub fn summary(&self) -> String {
        if self.random {
            return "random (seragam per negara)".to_owned();
        }
        if let Some(allowed) = &self.allowed {
            return allowed
                .iter()
                .map(CountryCode::as_str)
                .collect::<Vec<_>>()
                .join(",");
        }
        "semua kecuali deny-list".to_owned()
    }
}

fn is_default_denied(country: &CountryCode) -> bool {
    DEFAULT_DENY.contains(&country.as_str())
}

#[cfg(test)]
mod tests {
    use super::{CountryCode, CountryPolicy};

    #[test]
    fn kode_iso_divalidasi_bukan_hanya_dua_huruf() {
        assert!("XX".parse::<CountryCode>().is_err());
        assert_eq!("de".parse::<CountryCode>().expect("DE").to_string(), "DE");
    }

    #[test]
    fn allow_list_mengalahkan_default_deny() {
        let policy = CountryPolicy::new(Some("ID")).expect("policy");
        assert!(policy.allows(&"ID".parse().expect("country")));
        assert!(!policy.allows(&"DE".parse().expect("country")));
        let unrestricted = CountryPolicy::new(None).expect("policy");
        assert!(!unrestricted.allows(&"ID".parse().expect("country")));
        assert!(unrestricted.allows(&"DE".parse().expect("country")));
    }

    #[test]
    fn random_dan_kode_manual_tidak_boleh_dicampur() {
        assert!(CountryPolicy::new(Some("random,US")).is_err());
        assert!(CountryPolicy::new(Some("random")).is_ok());
    }
}
