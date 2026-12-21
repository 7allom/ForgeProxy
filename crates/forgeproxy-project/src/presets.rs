//! 3-tier saved filter preset management (Project → Global → Built-in).

pub use crate::query::{builtin_presets, resolve_preset, FilterPreset};

/// Storage scope for user-managed presets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PresetScope {
    Project,
    Global,
}

/// Resolution tier in precedence order: Project → Global → Built-in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PresetTier {
    Project,
    Global,
    Builtin,
}

/// A preset together with the winning tier it resolved from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolvedPreset {
    pub preset: FilterPreset,
    pub tier: PresetTier,
}

/// Return all effective presets ordered Project → Global → Built-in, with higher tiers
/// shadowing lower tiers on case-insensitive name match.
pub fn resolve_all(project: &[FilterPreset], global: &[FilterPreset]) -> Vec<ResolvedPreset> {
    let mut out: Vec<ResolvedPreset> = Vec::new();
    let seen = |out: &[ResolvedPreset], name: &str| {
        out.iter().any(|r| r.preset.name.eq_ignore_ascii_case(name))
    };
    for p in project {
        if !seen(&out, &p.name) {
            out.push(ResolvedPreset {
                preset: p.clone(),
                tier: PresetTier::Project,
            });
        }
    }
    for p in global {
        if !seen(&out, &p.name) {
            out.push(ResolvedPreset {
                preset: p.clone(),
                tier: PresetTier::Global,
            });
        }
    }
    for p in builtin_presets() {
        if !seen(&out, &p.name) {
            out.push(ResolvedPreset {
                preset: p,
                tier: PresetTier::Builtin,
            });
        }
    }
    out
}

/// Validate a preset name so it can be referenced unambiguously as `preset:<name>`.
pub fn validate_name(name: &str) -> Result<String, String> {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return Err("Preset name cannot be empty.".into());
    }
    if trimmed.chars().any(|c| c.is_whitespace() || matches!(c, ':' | '(' | ')' | '"' | '/' | '\\')) {
        return Err("Preset name cannot contain spaces or : ( ) \" / \\.".into());
    }
    Ok(trimmed.to_string())
}

/// Create a new preset or update an existing one (case-insensitive name match).
pub fn upsert_preset(
    list: &mut Vec<FilterPreset>,
    name: &str,
    query: &str,
    description: &str,
) -> Result<String, String> {
    let clean_name = validate_name(name)?;
    let clean_query = query.trim();
    if clean_query.is_empty() {
        return Err("Preset query cannot be empty.".into());
    }
    let clean_desc = description.trim().to_string();
    if let Some(existing) = list.iter_mut().find(|p| p.name.eq_ignore_ascii_case(&clean_name)) {
        existing.name = clean_name.clone();
        existing.query = clean_query.to_string();
        existing.description = clean_desc;
    } else {
        list.push(FilterPreset {
            name: clean_name.clone(),
            query: clean_query.to_string(),
            description: clean_desc,
        });
    }
    Ok(clean_name)
}

/// Rename a preset in `list` (case-insensitive lookup), rejecting collisions with another preset.
pub fn rename_preset(
    list: &mut [FilterPreset],
    old_name: &str,
    new_name: &str,
) -> Result<String, String> {
    let clean_new = validate_name(new_name)?;
    let Some(idx) = list.iter().position(|p| p.name.eq_ignore_ascii_case(old_name)) else {
        return Err(format!("Preset \"{old_name}\" not found."));
    };
    if list
        .iter()
        .enumerate()
        .any(|(i, p)| i != idx && p.name.eq_ignore_ascii_case(&clean_new))
    {
        return Err(format!("A preset named \"{clean_new}\" already exists."));
    }
    list[idx].name = clean_new.clone();
    Ok(clean_new)
}

/// Delete a preset from `list` (case-insensitive). Returns `true` if a preset was removed.
pub fn delete_preset(list: &mut Vec<FilterPreset>, name: &str) -> bool {
    let before = list.len();
    list.retain(|p| !p.name.eq_ignore_ascii_case(name));
    list.len() < before
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::project::ProjectFile;
    use crate::settings::UserSettings;

    #[test]
    fn three_tier_precedence_project_over_global_over_builtin() {
        let global = vec![
            FilterPreset {
                name: "no-static".into(),
                query: "-ext:js".into(),
                description: "Global override".into(),
            },
            FilterPreset {
                name: "my-global".into(),
                query: "host:global.test".into(),
                description: "".into(),
            },
        ];
        let project = vec![FilterPreset {
            name: "NO-STATIC".into(),
            query: "-ext:png".into(),
            description: "Project override".into(),
        }];

        let winner = resolve_preset("no-static", &project, &global).unwrap();
        assert_eq!(winner.query, "-ext:png");
        assert_eq!(winner.description, "Project override");

        let all = resolve_all(&project, &global);
        let ns = all.iter().find(|r| r.preset.name.eq_ignore_ascii_case("no-static")).unwrap();
        assert_eq!(ns.tier, PresetTier::Project);
        let mg = all.iter().find(|r| r.preset.name == "my-global").unwrap();
        assert_eq!(mg.tier, PresetTier::Global);
        let err = all.iter().find(|r| r.preset.name == "errors-only").unwrap();
        assert_eq!(err.tier, PresetTier::Builtin);
    }

    #[test]
    fn crud_operations_and_validation() {
        let mut list = Vec::new();
        assert!(upsert_preset(&mut list, "", "status:200", "").is_err());
        assert!(upsert_preset(&mut list, "bad name", "status:200", "").is_err());
        assert!(upsert_preset(&mut list, "bad:name", "status:200", "").is_err());
        assert!(upsert_preset(&mut list, "empty-q", "   ", "").is_err());

        upsert_preset(&mut list, "api-4xx", "host:api status:4xx", "API errors").unwrap();
        assert_eq!(list.len(), 1);
        upsert_preset(&mut list, "API-4XX", "host:api status:>=400", "Updated").unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].query, "host:api status:>=400");

        upsert_preset(&mut list, "other", "status:500", "").unwrap();
        assert!(rename_preset(&mut list, "api-4xx", "other").is_err());
        rename_preset(&mut list, "api-4xx", "api-err").unwrap();
        assert_eq!(list[0].name, "api-err");

        assert!(delete_preset(&mut list, "API-ERR"));
        assert!(!delete_preset(&mut list, "missing"));
        assert_eq!(list.len(), 1);
    }

    #[test]
    fn settings_and_project_deserialize_without_filter_presets() {
        let s: UserSettings = serde_json::from_str(r#"{"proxy_port":"8080"}"#).unwrap();
        assert!(s.filter_presets.is_empty());

        let mut f = ProjectFile::fresh("p");
        f.filter_presets.push(FilterPreset {
            name: "checkout".into(),
            query: "path:checkout".into(),
            description: "Checkout flow".into(),
        });
        let mut val = serde_json::to_value(&f).unwrap();
        let reloaded: ProjectFile = serde_json::from_value(val.clone()).unwrap();
        assert_eq!(reloaded.filter_presets.len(), 1);
        assert_eq!(reloaded.filter_presets[0].name, "checkout");

        val.as_object_mut().unwrap().remove("filter_presets");
        let legacy: ProjectFile = serde_json::from_value(val).unwrap();
        assert!(legacy.filter_presets.is_empty());
    }
}
