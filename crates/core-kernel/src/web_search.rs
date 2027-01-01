//! Configurable, URL-encoded web search shortcuts with an offline fallback.

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WebSearchSource {
    pub prefix: String,
    pub template_url: String,
    pub title: String,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WebSearchItem {
    pub source: String,
    pub query: String,
    pub url: String,
    pub fallback: bool,
}
#[derive(Clone, Debug)]
pub struct WebSearch {
    sources: Vec<WebSearchSource>,
    fallback_template: String,
}
impl Default for WebSearch {
    fn default() -> Self {
        Self::new(Vec::new())
    }
}
impl WebSearch {
    pub fn new(mut sources: Vec<WebSearchSource>) -> Self {
        if sources.is_empty() {
            sources = vec![
                WebSearchSource {
                    prefix: "g".into(),
                    template_url: "https://www.google.com/search?q={query}".into(),
                    title: "Google".into(),
                },
                WebSearchSource {
                    prefix: "gh".into(),
                    template_url: "https://github.com/search?q={query}".into(),
                    title: "GitHub".into(),
                },
                WebSearchSource {
                    prefix: "wiki".into(),
                    template_url: "https://en.wikipedia.org/wiki/Special:Search?search={query}"
                        .into(),
                    title: "Wikipedia".into(),
                },
                WebSearchSource {
                    prefix: "mdn".into(),
                    template_url: "https://developer.mozilla.org/en-US/search?q={query}".into(),
                    title: "MDN".into(),
                },
                WebSearchSource {
                    prefix: "npm".into(),
                    template_url: "https://www.npmjs.com/search?q={query}".into(),
                    title: "npm".into(),
                },
                WebSearchSource {
                    prefix: "crates".into(),
                    template_url: "https://crates.io/search?q={query}".into(),
                    title: "crates.io".into(),
                },
                WebSearchSource {
                    prefix: "ddg".into(),
                    template_url: "https://duckduckgo.com/?q={query}".into(),
                    title: "DuckDuckGo".into(),
                },
            ];
        }
        Self {
            sources,
            fallback_template: "https://duckduckgo.com/?q={query}".into(),
        }
    }
    pub fn configure(&mut self, sources: Vec<WebSearchSource>) {
        self.sources = sources.into_iter().take(32).collect();
    }
    pub fn search(&self, input: &str, local_hit: bool) -> Vec<WebSearchItem> {
        let input = input.trim();
        let (prefix, query) = input
            .split_once(' ')
            .map_or((String::new(), input), |(p, q)| {
                (p.to_ascii_lowercase(), q.trim())
            });
        let mut output = if prefix.is_empty() {
            Vec::new()
        } else {
            self.sources
                .iter()
                .filter(|s| s.prefix.eq_ignore_ascii_case(&prefix))
                .map(|s| WebSearchItem {
                    source: s.prefix.clone(),
                    query: query.to_owned(),
                    url: s.template_url.replace("{query}", &url_encode(query)),
                    fallback: false,
                })
                .collect::<Vec<_>>()
        };
        if output.is_empty() && !local_hit {
            output.push(WebSearchItem {
                source: "fallback".into(),
                query: input.to_owned(),
                url: self
                    .fallback_template
                    .replace("{query}", &url_encode(input)),
                fallback: true,
            });
        }
        output
    }

    pub fn match_shortcut(&self, input: &str) -> Vec<WebSearchItem> {
        let input = input.trim();
        let Some((prefix, query)) = input.split_once(' ') else {
            return Vec::new();
        };
        let query = query.trim();
        self.sources
            .iter()
            .filter(|source| source.prefix.eq_ignore_ascii_case(prefix))
            .map(|source| WebSearchItem {
                source: source.prefix.clone(),
                query: query.to_owned(),
                url: source.template_url.replace("{query}", &url_encode(query)),
                fallback: false,
            })
            .collect()
    }
    pub fn sources(&self) -> &[WebSearchSource] {
        &self.sources
    }
}
fn url_encode(value: &str) -> String {
    let mut output = String::new();
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            output.push(byte as char);
        } else if byte == b' ' {
            output.push('+');
        } else {
            output.push('%');
            output.push_str(&format!("{byte:02X}"));
        }
    }
    output
}
pub fn web_search_items(items: &[WebSearchItem]) -> Vec<sparkflow_core_search::SearchItem> {
    items
        .iter()
        .map(|item| {
            let label = match item.source.as_str() {
                "g" => "Google",
                "gh" => "GitHub",
                "wiki" => "Wikipedia",
                "mdn" => "MDN",
                "npm" => "npm",
                "crates" => "crates.io",
                "ddg" => "DuckDuckGo",
                "fallback" => "Web",
                other => other,
            };
            let title = if item.query.is_empty() {
                format!("打开 {label}")
            } else {
                format!("在 {label} 中搜索 {}", item.query)
            };
            let mut row = sparkflow_core_search::SearchItem::new(
                format!("web:{}", item.url),
                title,
                item.url.clone(),
            );
            row.source = "web".into();
            row
        })
        .collect()
}
