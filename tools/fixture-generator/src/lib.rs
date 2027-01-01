//! Deterministic candidate fixtures shared by the M0 UI spikes.
//!
//! The generator intentionally has no clock, filesystem, or random-device input.
//! Calling [`generate_fixtures`] with the default seed always returns the same
//! 50,000 records, which keeps benchmark comparisons reproducible.

use serde::{Deserialize, Serialize};
use std::io::{self, Write};
use std::path::Path;

/// Number of records used by the M0 gate.
pub const FIXTURE_COUNT: usize = 50_000;
/// Stable seed for every M0 benchmark run.
pub const DEFAULT_SEED: u64 = 0x5350_4152_4B46_4C4F;

const CHINESE: &[&str] = &[
    "文件整理工作流",
    "快速打开应用",
    "日报模板",
    "项目文档搜索",
    "会议纪要",
    "剪贴板历史",
    "下载目录清理",
    "发布前检查",
];
const ENGLISH: &[&str] = &[
    "Build release workflow",
    "Open terminal command",
    "Search project files",
    "Review pull request",
    "Deploy staging service",
    "Format changed files",
    "Generate changelog",
    "Toggle dark mode",
];
const JAPANESE: &[&str] = &[
    "日本語メモ検索",
    "請求書を開く",
    "開発環境を起動",
    "会議資料を整理",
    "最近のファイル",
    "翻訳ワークフロー",
];
const KOREAN: &[&str] = &[
    "한국어 문서 검색",
    "프로젝트 빌드 실행",
    "회의 메모 열기",
    "다운로드 정리",
    "배포 상태 확인",
    "즐겨찾기 앱 실행",
];
const EMOJI: &[&str] = &["🚀", "🧭", "🛠️", "📚", "🔍", "✅", "⚡", "🌏"];
const COMMANDS: &[&str] = &[
    "cargo test --workspace",
    "git status --short",
    "rg --hidden TODO",
    "pnpm lint",
    "docker compose up",
    "kubectl get pods",
    "swift build",
    "npm run release",
];
const ROOTS: &[&str] = &["Projects", "工作区", "開発", "프로젝트", "資料"];
const EXTENSIONS: &[&str] = &["md", "rs", "toml", "json", "txt", "yaml", "swift"];

/// A single searchable workflow or application candidate.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
pub struct Candidate {
    /// Stable ordinal in generation order.
    pub id: u32,
    /// Display title containing one of the language families.
    pub title: String,
    /// Candidate kind used by the two UI shells.
    pub kind: String,
    /// Language family marker (`zh`, `en`, `ja`, `ko`, or `emoji`).
    pub language: String,
    /// Deep path-like context used to exercise truncation and matching.
    pub path: String,
    /// Number of path segments in [`Self::path`].
    pub path_depth: u8,
    /// Stable simulated frecency score. Higher values should rank first.
    pub frecency: f32,
    /// Search text with all user-visible fields joined once.
    pub search_text: String,
}

/// A tiny deterministic pseudo-random generator.
#[derive(Clone, Copy, Debug)]
struct Lcg(u64);

impl Lcg {
    fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        // PCG's well-known LCG multiplier with an odd stream increment. We do
        // not need cryptographic randomness, only a stable, portable sequence.
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        self.0
    }

    fn choose<'a>(&mut self, values: &'a [&'a str]) -> &'a str {
        let index = ((self.next_u64() >> 32) as usize) % values.len();
        values[index]
    }

    fn range_u8(&mut self, low: u8, high: u8) -> u8 {
        debug_assert!(low <= high);
        let span = u64::from(high) - u64::from(low) + 1;
        low + (((self.next_u64() >> 32) % span) as u8)
    }
}

/// Generate the fixed-size fixture set with the default M0 seed.
pub fn generate_fixtures() -> Vec<Candidate> {
    generate_fixtures_with_seed(DEFAULT_SEED)
}

/// Generate [`FIXTURE_COUNT`] candidates from a caller-provided stable seed.
pub fn generate_fixtures_with_seed(seed: u64) -> Vec<Candidate> {
    let mut rng = Lcg::new(seed);
    let mut records = Vec::with_capacity(FIXTURE_COUNT);

    for id in 0..FIXTURE_COUNT {
        let language_slot = id % 5;
        let language = match language_slot {
            0 => "zh",
            1 => "en",
            2 => "ja",
            3 => "ko",
            _ => "emoji",
        };
        let (title_base, kind) = match language_slot {
            0 => (rng.choose(CHINESE), "document"),
            1 => {
                let title = if id % 2 == 0 {
                    rng.choose(ENGLISH)
                } else {
                    rng.choose(COMMANDS)
                };
                (title, if id % 2 == 0 { "workflow" } else { "command" })
            }
            2 => (rng.choose(JAPANESE), "document"),
            3 => (rng.choose(KOREAN), "workflow"),
            _ => (rng.choose(EMOJI), "application"),
        };

        let depth = 3 + rng.range_u8(0, 9);
        let root = rng.choose(ROOTS);
        let extension = rng.choose(EXTENSIONS);
        let path = make_path(root, id, depth, extension, &mut rng);
        let title = format!("{title_base} #{:05}", id + 1);
        let frecency = make_frecency(id, &mut rng);
        let search_text = format!("{title} {kind} {language} {path}");

        records.push(Candidate {
            id: id as u32,
            title,
            kind: kind.to_owned(),
            language: language.to_owned(),
            path,
            path_depth: depth,
            frecency,
            search_text,
        });
    }

    records
}

fn make_path(root: &str, id: usize, depth: u8, extension: &str, rng: &mut Lcg) -> String {
    let mut path = format!("/{root}");
    for segment in 0..depth {
        let token = match (id + usize::from(segment)) % 4 {
            0 => format!("团队-{:02}", rng.next_u64() % 100),
            1 => format!("workflow-{:02}", rng.next_u64() % 100),
            2 => format!("資料{:02}", rng.next_u64() % 100),
            _ => format!("프로젝트-{:02}", rng.next_u64() % 100),
        };
        path.push('/');
        path.push_str(&token);
    }
    path.push('/');
    path.push_str(&format!("candidate-{id:05}.{extension}"));
    path
}

fn make_frecency(id: usize, rng: &mut Lcg) -> f32 {
    // Keep a broad but bounded score distribution. The deterministic ordinal
    // component avoids accidental ties while the pseudo-random component gives
    // the list realistic rank changes between adjacent records.
    let recency = ((FIXTURE_COUNT - id) as f32 / FIXTURE_COUNT as f32) * 100.0;
    let frequency = (rng.next_u64() % 10_000) as f32 / 100.0;
    recency + frequency
}

/// Write one JSON object per line to a writer.
pub fn write_jsonl<W: Write>(records: &[Candidate], mut writer: W) -> io::Result<()> {
    for candidate in records {
        serde_json::to_writer(&mut writer, candidate).map_err(io::Error::other)?;
        writer.write_all(b"\n")?;
    }
    writer.flush()
}

/// Write one JSON object per line to a file path.
pub fn write_jsonl_file<P: AsRef<Path>>(records: &[Candidate], path: P) -> io::Result<()> {
    let file = std::fs::File::create(path)?;
    write_jsonl(records, io::BufWriter::new(file))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    #[test]
    fn default_generation_is_deterministic() {
        let first = generate_fixtures();
        let second = generate_fixtures();
        assert_eq!(first.len(), FIXTURE_COUNT);
        assert_eq!(first, second);
        assert_eq!(first[0].id, 0);
        assert_eq!(first[49_999].id, 49_999);
    }

    #[test]
    fn distribution_covers_all_required_families() {
        let records = generate_fixtures();
        let languages: BTreeSet<_> = records.iter().map(|item| item.language.as_str()).collect();
        assert_eq!(languages, BTreeSet::from(["zh", "en", "ja", "ko", "emoji"]));
        for language in ["zh", "en", "ja", "ko", "emoji"] {
            assert_eq!(
                records
                    .iter()
                    .filter(|item| item.language == language)
                    .count(),
                FIXTURE_COUNT / 5
            );
        }
        assert!(
            records
                .iter()
                .any(|item| item.title.chars().any(|ch| ch as u32 >= 0x1F000))
        );
        assert!(records.iter().any(|item| item.path_depth >= 10));
        assert!(records.iter().all(|item| item.path_depth >= 3));
        assert!(records.iter().all(|item| item.frecency.is_finite()));
        assert!(records.iter().any(|item| item.frecency > 100.0));
        for root in ["文件", "日本語", "한국어", "Build", "🚀"] {
            assert!(
                records.iter().any(|item| item.title.contains(root)),
                "fixture corpus is missing required query root {root:?}"
            );
        }
    }

    #[test]
    fn jsonl_is_one_record_per_line_and_round_trips() {
        let records = generate_fixtures_with_seed(7);
        let mut bytes = Vec::new();
        write_jsonl(&records[..3], &mut bytes).expect("write JSONL");
        let text = String::from_utf8(bytes).expect("UTF-8 JSONL");
        let parsed: Vec<Candidate> = text
            .lines()
            .map(|line| serde_json::from_str(line).expect("valid candidate JSON"))
            .collect();
        assert_eq!(parsed, records[..3]);
        assert_eq!(text.lines().count(), 3);
    }
}
