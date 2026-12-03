//! Plain-English labels for NENA-STA-021 common registry codes.
//!
//! Dispatchers watching a neighboring agency's calls want common human labels by
//! default (`Structure Fire`, `En Route`) while still being able to inspect the
//! neighbor's raw local CAD codes (`SIG-F`, `10-76`) on demand.

/// Human-readable label for a NENA `EIDO-IncidentType-Common` code.
/// Falls back to the raw code when a registry code has no tailored label.
pub fn incident_type_label(code: &str) -> String {
    let label = match code {
        "911H" => "911 Hang-Up",
        "911OPN" => "911 Open Line",
        "ABDOM" => "Abdominal Pain",
        "ABDUCTF" => "Abduction (Family)",
        "ABDUCTNF" => "Abduction (Non-Family)",
        "ABUSE" => "Abuse / Neglect",
        "ACCIND" => "Industrial Accident",
        "ACTSHOOT" => "Active Shooter",
        "AIRINC" => "Aircraft Incident",
        "ALLERGIC" => "Allergic Reaction",
        "ALRBA" => "Burglar Alarm (Audible)",
        "ALRBOX" => "Fire Box Alarm",
        "ALRBS" => "Burglar Alarm (Silent)",
        "ALRCO" => "CO Alarm",
        "ALRF" => "Fire Alarm",
        "ALRGAS" => "Gas Alarm",
        "ALRHEAT" => "Heat Detector Alarm",
        "ALRMED" => "Medical Alarm",
        "ALRNGAS" => "Natural Gas Alarm",
        "ALRPANA" => "Panic Alarm (Audible)",
        "ALRPANS" => "Panic Alarm (Silent)",
        "ALRPULL" => "Pull Station Alarm",
        "ALRROBA" => "Robbery Alarm (Audible)",
        "ALRROBS" => "Robbery Alarm (Silent)",
        "ALRWTR" => "Waterflow Fire Alarm",
        "ALS" => "ALS Medical",
        "ANIMAL" => "Animal Call",
        "ASSAULT" => "Assault",
        "ASSIST" => "Agency Assist",
        "BACK" => "Back Pain",
        "BARICADE" => "Barricaded Subject",
        "BLDCLPSE" => "Building Collapse",
        "BLEEDING" => "Hemorrhage / Bleeding",
        "BLS" => "BLS Medical",
        "BOMB" => "Bomb Threat / Device",
        "BRGCLPSE" => "Bridge Collapse",
        "BURGLARY" => "Burglary",
        "BURN" => "Burn Injury",
        "CARDIAC" => "Cardiac Arrest",
        "CARJACK" => "Carjacking",
        "CHEMICAL" => "Chemical Incident",
        "CHESPAIN" => "Chest Pain",
        "CHOKE" => "Choking",
        "CITASST" => "Citizen Assist",
        "CIVDIS" => "Civil Disturbance",
        "DIABETIC" => "Diabetic Emergency",
        "DISTURB" => "Disturbance",
        "DOMESTIC" => "Domestic Disturbance",
        "DROWN" => "Drowning / Water Rescue",
        "ELECTROC" => "Electrocution",
        "ELEVATOR" => "Elevator Rescue",
        "EXPLOSN" => "Explosion",
        "FALL" => "Fall Injury",
        "FALARM" => "Fire Alarm",
        "FBRUSH" => "Brush / Wildland Fire",
        "FCHIMNEY" => "Chimney Fire",
        "FCOMM" => "Commercial Fire",
        "FELEC" => "Electrical Fire",
        "FGAS" => "Gas Fire",
        "FGRASS" => "Grass Fire",
        "FHIGHRSE" => "High-Rise Fire",
        "FIGHT" => "Fight",
        "FMARINE" => "Marine / Boat Fire",
        "FOTHER" => "Fire (Other)",
        "FOUTSIDE" => "Outside Fire",
        "FRESID" => "Residential Fire",
        "FRUBBISH" => "Rubbish / Dumpster Fire",
        "FSMOKE" => "Smoke Investigation",
        "FSTRU" => "Structure Fire",
        "FVEH" => "Vehicle Fire",
        "FWILDLND" => "Wildland Fire",
        "GASLEAK" => "Gas Leak",
        "HAZMAT" => "HazMat Incident",
        "HEADACHE" => "Headache",
        "HEART" => "Heart Problem",
        "HEAT" => "Heat / Cold Exposure",
        "HOMICIDE" => "Homicide",
        "HOSTAGE" => "Hostage",
        "INJURY" => "Traumatic Injury",
        "LARCENY" => "Larceny / Theft",
        "LIFTASST" => "Lift Assist",
        "MATERN" => "Maternity / Childbirth",
        "MEDICAL" => "Medical Emergency",
        "MENTAL" => "Behavioral / Mental Health",
        "MISSING" => "Missing Person",
        "MVA" => "Motor Vehicle Crash",
        "MVAFATAL" => "Fatal Motor Vehicle Crash",
        "MVAHIT" => "Hit & Run Crash",
        "MVAINJY" => "Motor Vehicle Crash (Injury)",
        "MVAPED" => "Vehicle vs. Pedestrian",
        "MVAPROP" => "Motor Vehicle Crash (Property)",
        "MVAUNKN" => "Motor Vehicle Crash (Unknown Injury)",
        "ODOR" => "Odor Investigation",
        "OVERDOSE" => "Overdose / Poisoning",
        "POWER" => "Power Lines Down",
        "PREG" => "Pregnancy / Childbirth",
        "PSYCH" => "Psychiatric Emergency",
        "PURSUIT" => "Vehicle Pursuit",
        "RESCUE" => "Technical Rescue",
        "RESPIR" => "Breathing Problem",
        "ROBBERY" => "Robbery",
        "SEIZURE" => "Seizure",
        "SHOOT" => "Shooting",
        "SICK" => "Sick Person",
        "STAB" => "Stabbing",
        "STROKE" => "Stroke / CVA",
        "SUICIDE" => "Suicidal Subject",
        "SUSP" => "Suspicious Activity",
        "THEFT" => "Theft",
        "TRAFFIC" => "Traffic Incident",
        "TRAUMA" => "Trauma",
        "TRESPASS" => "Trespassing",
        "UNCON" => "Unconscious / Fainting",
        "UNKN" => "Unknown Problem",
        "WATER" => "Water Rescue",
        "WEAPON" => "Weapon Offense",
        "WELFARE" => "Welfare Check",
        "WIRES" => "Wires Down",
        _ => return code.to_owned(),
    };
    label.to_owned()
}

/// Human-readable label for a NENA `EIDO-IncidentStatus-Common` value.
pub fn incident_status_label(code: &str) -> String {
    let label = match code {
        "Active" => "Active",
        "Cancelled" => "Cancelled",
        "Closed" => "Closed",
        "FireUnderControl" => "Under Control",
        "NewLocation" => "New Location",
        "ReOpened" => "Re-Opened",
        "ResourcesAssigned" => "Dispatched",
        "ResourcesEnroute" => "En Route",
        "ResourcesOnscene" => "On Scene",
        "StructureCleared" => "Structure Cleared",
        _ => return split_camel_case(code),
    };
    label.to_owned()
}

/// Picks the most operationally specific common call status for concise queue display.
pub fn primary_incident_status_label(common: &[String], is_holding: bool) -> String {
    if common.iter().any(|s| s == "Cancelled") {
        return "Cancelled".to_owned();
    }
    if common.iter().any(|s| s == "Closed") {
        return "Closed".to_owned();
    }
    if is_holding {
        return "Holding".to_owned();
    }
    for preferred in [
        "StructureCleared",
        "FireUnderControl",
        "ResourcesOnscene",
        "ResourcesEnroute",
        "ResourcesAssigned",
        "ReOpened",
        "NewLocation",
        "Active",
    ] {
        if common.iter().any(|s| s == preferred) {
            return incident_status_label(preferred);
        }
    }
    common
        .first()
        .map(|s| incident_status_label(s))
        .unwrap_or_else(|| "Active".to_owned())
}

/// Human-readable label for a NENA primary/secondary unit status value.
pub fn unit_status_label(code: &str) -> String {
    let label = match code {
        "Available" => "Available",
        "NotAvailable" => "Busy",
        "ConditionalAvailable" => "Cond. Avail",
        "Dispatched" => "Dispatched",
        "EnRoute" => "En Route",
        "OnScene" => "On Scene",
        "Transporting" => "Transporting",
        "ArrivedAtDestination" => "At Destination",
        "AtHospital" => "At Hospital",
        "Cleared" => "Cleared",
        "InService" => "In Service",
        "InQuarters" => "In Quarters",
        "OutOfService" => "Out of Service",
        "Staging" => "Staging",
        "Acknowledged" => "Ack",
        "Delayed" => "Delayed",
        _ => return split_camel_case(code),
    };
    label.to_owned()
}

/// Short queue-chip abbreviation for a unit's operational status.
pub fn unit_status_short(secondary: &[String], primary: &str) -> &'static str {
    for (needle, short) in [
        ("OnScene", "ONS"),
        ("Transporting", "TXP"),
        ("ArrivedAtDestination", "HOSP"),
        ("AtHospital", "HOSP"),
        ("EnRoute", "ENR"),
        ("Staging", "STG"),
        ("Dispatched", "DSP"),
        ("Acknowledged", "ACK"),
        ("Cleared", "CLR"),
        ("OutOfService", "OOS"),
        ("InQuarters", "INQ"),
        ("InService", "AVL"),
    ] {
        if secondary.iter().any(|s| s == needle) {
            return short;
        }
    }
    match primary {
        "Available" => "AVL",
        "ConditionalAvailable" => "CND",
        _ => "BSY",
    }
}

/// Human-readable label for a NENA `EIDO-EmergencyResourceType-Common` code.
pub fn unit_type_label(code: &str) -> String {
    let label = match code {
        "StructureFireEngineType1" | "StructureFireEngineType2" => "Engine",
        "WildlandFireEngineType3" | "WildlandFireEngineType4" | "WildlandFireEngineType6" => {
            "Brush Engine"
        }
        "FireTruckLadder" | "FireTruckAerial" | "FireTruckQuint" => "Ladder / Truck",
        "CommandLevel1" | "CommandLevel2" | "CommandLevel3" => "Chief / Command",
        "GroundALSAmbulance" => "ALS Medic",
        "GroundBLSAmbulance" => "BLS Ambulance",
        "AirAmbulance" => "Air Medical",
        "PatrolUnit" => "Patrol",
        "TrafficUnit" => "Traffic / Trooper",
        "SupervisorUnit" => "Supervisor",
        "K9Unit" => "K9",
        "RescueUnit" | "HeavyRescue" => "Rescue",
        "HazMatUnit" => "HazMat",
        "Tender" | "WaterTender" => "Water Tender",
        _ => return split_camel_case(code),
    };
    label.to_owned()
}

/// Human-readable label for common APCO/NENA disposition codes when no
/// local description text is provided.
pub fn disposition_label(code: &str) -> Option<&'static str> {
    match code {
        "01" => Some("Report Taken / Handled"),
        "02" => Some("Arrest Made"),
        "03" => Some("Citation Issued"),
        "04" => Some("Warning Issued"),
        "05" => Some("Unable to Locate"),
        "06" => Some("Gone on Arrival"),
        "07" => Some("Unfounded"),
        "08" => Some("Cancelled Prior to Arrival"),
        "23" => Some("Fire Extinguished"),
        "45" => Some("Patient Transported"),
        _ => None,
    }
}

/// Infers a clean high-level discipline tag (`Fire`, `EMS`, `Police`) from an
/// agency type token (`urn:emergency:service:responder` suffix).
pub fn discipline_from_agency_type(agency_type: &str) -> Option<&'static str> {
    let lower = agency_type.to_ascii_lowercase();
    if lower == "fire" || lower.starts_with("fire.") {
        Some("Fire")
    } else if lower == "ems" || lower.starts_with("ems.") || lower.contains("ambulance") {
        Some("EMS")
    } else if lower == "police" || lower.starts_with("police.") || lower.starts_with("law") {
        Some("Police")
    } else {
        None
    }
}

/// Infers a high-level discipline tag (`Fire`, `EMS`, `Police`) from a common
/// emergency resource type when the sending agency only lists `psap`.
pub fn discipline_from_resource_type(resource_type: &str) -> Option<&'static str> {
    let lower = resource_type.to_ascii_lowercase();
    if lower.contains("fire")
        || lower.contains("ladder")
        || lower.contains("engine")
        || lower.contains("tender")
        || lower.contains("hazmat")
        || lower.contains("brush")
        || lower.contains("command")
    {
        Some("Fire")
    } else if lower.contains("ambulance")
        || lower.contains("medic")
        || lower.contains("ems")
        || lower.contains("airmedical")
    {
        Some("EMS")
    } else if lower.contains("patrol")
        || lower.contains("traffic")
        || lower.contains("police")
        || lower.contains("swat")
        || lower.contains("k9")
        || lower.contains("detective")
    {
        Some("Police")
    } else {
        None
    }
}

/// Splits a `CamelCase` registry token into readable words.
pub fn split_camel_case(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 4);
    let mut prev_lower = false;
    for ch in s.chars() {
        if prev_lower && ch.is_ascii_uppercase() {
            out.push(' ');
        }
        out.push(ch);
        prev_lower = ch.is_ascii_lowercase();
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_known_nena_codes_to_plain_english() {
        assert_eq!(incident_type_label("FSTRU"), "Structure Fire");
        assert_eq!(
            incident_type_label("MVAINJY"),
            "Motor Vehicle Crash (Injury)"
        );
        assert_eq!(incident_status_label("ResourcesOnscene"), "On Scene");
        assert_eq!(unit_status_label("EnRoute"), "En Route");
        assert_eq!(unit_type_label("StructureFireEngineType1"), "Engine");
        assert_eq!(
            primary_incident_status_label(&["Active".to_owned()], true),
            "Holding"
        );
        assert_eq!(
            primary_incident_status_label(
                &["Active".to_owned(), "ResourcesOnscene".to_owned()],
                false
            ),
            "On Scene"
        );
    }
}
