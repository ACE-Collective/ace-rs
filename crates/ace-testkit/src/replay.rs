//! Serving recorded HTTP exchanges to a lookup module, so its tests never reach the internet.
//!
//! The reference dumps keep the exchanges a lookup made in `<dump>.http/http.json`, with each
//! response body in its own file (`tools/ace3/dumps/run_module.py`). `HttpReplay` serves them on
//! 127.0.0.1 over plain HTTP. A request for `/<scheme>/<host>/<path>` gets the recorded response
//! to `<scheme>://<host>/<path>`, and a request nothing was recorded for gets a 404 and is noted,
//! so a test can fail on it. URLs inside the bodies of chosen responses, such as a bootstrap
//! registry's server list, are pointed at the replay too, so the module comes back here.
//!
//! A URL asked for more than once gets its recorded responses in the order they were recorded,
//! and the last one again after that, so a job polled until it finishes answers "running,
//! running, done" as it did for ace3. The replay keeps each request's headers and body, so a
//! test can check what the module sent.
//!
//! A [`Recording`] is the exchanges in memory: loaded from a directory, or made up from nothing,
//! then changed before [`HttpReplay::serve`] serves it. A test that needs one answer its recording
//! lacks (a 404, a truncated page) replaces or adds that one answer instead of writing the
//! recording out again:
//!
//! ```no_run
//! # async fn example(dir: &std::path::Path) -> Result<(), ace_testkit::HarnessError> {
//! use ace_testkit::replay::{Answer, HttpReplay, Recording};
//!
//! let missing = Answer::new(404, r#"{"error": "not found"}"#).content_type("application/json");
//! let recording = Recording::load(dir)?.answer("GET", "https://api.example.com/v1/items", missing);
//! let replay = HttpReplay::serve(recording).await?;
//! # Ok(())
//! # }
//! ```

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::{Arc, Mutex};

use regex::bytes::Regex;
use serde::Deserialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;

use crate::HarnessError;

#[derive(Deserialize)]
struct RecordingFile {
    exchanges: Vec<RecordedExchange>,
}

#[derive(Deserialize)]
struct RecordedExchange {
    method: String,
    url: String,
    status: Option<u16>,
    #[serde(default)]
    response_headers: std::collections::BTreeMap<String, String>,
    body_file: Option<String>,
}

/// What the replay answers a request with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Answer {
    pub status: u16,
    /// The `Content-Type` header, the only header the replay sends back.
    pub content_type: Option<String>,
    pub body: Vec<u8>,
}

impl Answer {
    /// `status` with `body`, and no `Content-Type`.
    pub fn new(status: u16, body: impl Into<Vec<u8>>) -> Answer {
        Answer {
            status,
            content_type: None,
            body: body.into(),
        }
    }

    /// The answer with `content_type` as its `Content-Type`.
    pub fn content_type(mut self, content_type: &str) -> Answer {
        self.content_type = Some(content_type.to_owned());
        self
    }
}

#[derive(Debug, Clone)]
struct Exchange {
    method: String,
    url: String,
    answer: Answer,
}

/// The exchanges a replay serves, read from a recording's directory or made up in a test, and
/// changed before they're served.
#[derive(Debug, Clone, Default)]
pub struct Recording {
    exchanges: Vec<Exchange>,
    rewrite: Vec<String>,
}

impl Recording {
    /// A recording with no exchanges: every request gets a 404 until answers are added.
    pub fn new() -> Recording {
        Recording::default()
    }

    /// The exchanges in `dir/http.json` that can be replayed: not one whose body was too large to
    /// keep, nor a request that failed.
    pub fn load(dir: &Path) -> Result<Recording, HarnessError> {
        let path = dir.join("http.json");
        let text = std::fs::read_to_string(&path)
            .map_err(|e| HarnessError::Fixture(format!("{}: {e}", path.display())))?;
        let file: RecordingFile = serde_json::from_str(&text)
            .map_err(|e| HarnessError::Fixture(format!("{}: {e}", path.display())))?;
        let mut recording = Recording::new();
        for recorded in file.exchanges {
            let (Some(status), Some(body_file)) = (recorded.status, &recorded.body_file) else {
                continue;
            };
            let body_path = dir.join(body_file);
            let body = std::fs::read(&body_path)
                .map_err(|e| HarnessError::Fixture(format!("{}: {e}", body_path.display())))?;
            let content_type = recorded
                .response_headers
                .iter()
                .find(|(name, _)| name.eq_ignore_ascii_case("content-type"))
                .map(|(_, value)| value.clone());
            recording.exchanges.push(Exchange {
                method: recorded.method,
                url: recorded.url,
                answer: Answer {
                    status,
                    content_type,
                    body,
                },
            });
        }
        Ok(recording)
    }

    /// The recording with every `http://` and `https://` URL in the bodies of the answers to URLs
    /// that start with one of `prefixes` pointed at the replay, so a module that follows them
    /// comes back to it. The URLs are pointed when the recording is served, so answers added
    /// after this are pointed too.
    pub fn rewriting(mut self, prefixes: &[&str]) -> Recording {
        self.rewrite
            .extend(prefixes.iter().map(|prefix| (*prefix).to_owned()));
        self
    }

    /// The recording with `answer` as the only answer to `method` on `url`, in place of what was
    /// recorded for it, or added when nothing was.
    pub fn answer(self, method: &str, url: &str, answer: Answer) -> Recording {
        self.without(method, url).add(method, url, answer)
    }

    /// The recording with `answer` added to those for `method` on `url`: served after them, in
    /// the order they were added, and again after that.
    pub fn add(mut self, method: &str, url: &str, answer: Answer) -> Recording {
        self.exchanges.push(Exchange {
            method: method.to_owned(),
            url: url.to_owned(),
            answer,
        });
        self
    }

    /// The recording with nothing for `method` on `url`, which the replay then answers with a 404.
    pub fn without(mut self, method: &str, url: &str) -> Recording {
        self.exchanges
            .retain(|e| !(e.method == method && e.url == url));
        self
    }

    /// The first answer recorded for `method` on `url`, to make a changed one from.
    pub fn recorded(&self, method: &str, url: &str) -> Option<&Answer> {
        self.exchanges
            .iter()
            .find(|e| e.method == method && e.url == url)
            .map(|e| &e.answer)
    }

    /// The exchanges, with the URLs in the chosen bodies pointed at `base`.
    fn served_at(self, base: &str) -> Vec<Exchange> {
        let url_pattern = Regex::new(r"(https?)://").expect("valid regex");
        let rewrite = self.rewrite;
        self.exchanges
            .into_iter()
            .map(|mut exchange| {
                if rewrite
                    .iter()
                    .any(|prefix| exchange.url.starts_with(prefix.as_str()))
                {
                    exchange.answer.body = url_pattern
                        .replace_all(&exchange.answer.body, format!("{base}/$1/").as_bytes())
                        .into_owned();
                }
                exchange
            })
            .collect()
    }
}

/// A request the replay received.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    pub method: String,
    /// The original URL.
    pub url: String,
    /// The headers, as sent.
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Request {
    /// The first header named `name`, in any case.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

#[derive(Default)]
struct Log {
    requests: Vec<Request>,
    unmatched: Vec<String>,
    /// How many times each (method, URL) was asked for.
    served: HashMap<(String, String), usize>,
}

/// A local server for recorded exchanges.
pub struct HttpReplay {
    base: String,
    log: Arc<Mutex<Log>>,
    task: JoinHandle<()>,
}

impl HttpReplay {
    /// Serves the exchanges in `dir/http.json`. The bodies of responses to URLs that start with
    /// one of `rewrite` get every `http://` and `https://` URL in them pointed here.
    pub async fn start(dir: &Path, rewrite: &[&str]) -> Result<HttpReplay, HarnessError> {
        HttpReplay::serve(Recording::load(dir)?.rewriting(rewrite)).await
    }

    /// Serves `recording` on a port of 127.0.0.1's own.
    pub async fn serve(recording: Recording) -> Result<HttpReplay, HarnessError> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        HttpReplay::serve_on(listener, vec![recording], None).await
    }

    /// Serves several recordings on `listener`, as one server, such as the recorded-response
    /// service of the Compose stack's end-to-end test. Rewritten URLs point at `public_base`,
    /// the URL clients reach the server at, or at the listener's own address.
    pub async fn serve_on(
        listener: TcpListener,
        recordings: Vec<Recording>,
        public_base: Option<String>,
    ) -> Result<HttpReplay, HarnessError> {
        let addr: SocketAddr = listener.local_addr()?;
        let base = public_base.unwrap_or_else(|| format!("http://{addr}"));
        let exchanges: Vec<Exchange> = recordings
            .into_iter()
            .flat_map(|recording| recording.served_at(&base))
            .collect();
        let exchanges = Arc::new(exchanges);
        let log = Arc::new(Mutex::new(Log::default()));
        let task = {
            let log = log.clone();
            tokio::spawn(async move {
                while let Ok((stream, _)) = listener.accept().await {
                    let exchanges = exchanges.clone();
                    let log = log.clone();
                    tokio::spawn(async move {
                        if let Err(e) = serve(stream, &exchanges, &log).await {
                            eprintln!("http replay: {e}");
                        }
                    });
                }
            })
        };
        Ok(HttpReplay { base, log, task })
    }

    /// Where the replay serves `original`.
    pub fn local_url(&self, original: &str) -> String {
        match original.split_once("://") {
            Some((scheme, rest)) => format!("{}/{scheme}/{rest}", self.base),
            None => format!("{}/{original}", self.base),
        }
    }

    /// The original URL of every request, in order.
    pub fn requested(&self) -> Vec<String> {
        self.requests().into_iter().map(|r| r.url).collect()
    }

    /// Every request, in order, with its method and body.
    pub fn requests(&self) -> Vec<Request> {
        self.log
            .lock()
            .map(|log| log.requests.clone())
            .unwrap_or_default()
    }

    /// Requests nothing was recorded for.
    pub fn unmatched(&self) -> Vec<String> {
        self.log
            .lock()
            .map(|log| log.unmatched.clone())
            .unwrap_or_default()
    }
}

impl Drop for HttpReplay {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn serve(
    mut stream: TcpStream,
    exchanges: &[Exchange],
    log: &Mutex<Log>,
) -> std::io::Result<()> {
    let mut head = Vec::new();
    let mut buffer = [0u8; 4096];
    while !head.windows(4).any(|w| w == b"\r\n\r\n") {
        let read = stream.read(&mut buffer).await?;
        if read == 0 {
            return Ok(());
        }
        head.extend_from_slice(&buffer[..read]);
    }
    let end = head
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map_or(head.len(), |at| at + 4);
    let mut body = head.split_off(end);
    let head = String::from_utf8_lossy(&head);
    let headers: Vec<(String, String)> = head
        .lines()
        .skip(1)
        .filter_map(|line| line.split_once(':'))
        .map(|(name, value)| (name.trim().to_owned(), value.trim().to_owned()))
        .collect();
    let length = headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
        .and_then(|(_, value)| value.parse::<usize>().ok())
        .unwrap_or(0);
    while body.len() < length {
        let read = stream.read(&mut buffer).await?;
        if read == 0 {
            break;
        }
        body.extend_from_slice(&buffer[..read]);
    }
    let mut request_line = head.lines().next().unwrap_or_default().split(' ');
    let method = request_line.next().unwrap_or_default().to_owned();
    let path = request_line.next().unwrap_or_default();
    let original = match path.trim_start_matches('/').split_once('/') {
        Some((scheme, rest)) => format!("{scheme}://{rest}"),
        None => path.to_owned(),
    };
    let found = match log.lock() {
        Ok(mut log) => {
            let served = log
                .served
                .entry((method.clone(), original.clone()))
                .or_insert(0);
            let matching: Vec<&Exchange> = exchanges
                .iter()
                .filter(|e| e.method == method && e.url == original)
                .collect();
            // the nth request for a URL gets its nth recorded response, then the last again
            let found = matching.get(*served).or(matching.last()).copied();
            *served += 1;
            log.requests.push(Request {
                method: method.clone(),
                url: original.clone(),
                headers,
                body,
            });
            if found.is_none() {
                log.unmatched.push(format!("{method} {original}"));
            }
            found
        }
        Err(_) => None,
    };
    let (status, content_type, body): (u16, Option<&str>, &[u8]) = match found {
        Some(e) => (
            e.answer.status,
            e.answer.content_type.as_deref(),
            &e.answer.body,
        ),
        None => (404, Some("text/plain"), b"not recorded"),
    };
    let mut response = format!("HTTP/1.1 {status} Replayed\r\n");
    if let Some(content_type) = content_type {
        response.push_str(&format!("Content-Type: {content_type}\r\n"));
    }
    response.push_str(&format!(
        "Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    ));
    stream.write_all(response.as_bytes()).await?;
    stream.write_all(body).await?;
    stream.shutdown().await
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `tests/fixtures/replay`: a made-up recording with a URL answered twice, a request that
    /// failed and a response whose body names another URL.
    fn recorded() -> Recording {
        Recording::load(&crate::manifest_dir().join("tests/fixtures/replay")).expect("loads")
    }

    /// What the replay answers `method` to `url` with: the status, the content type and the body.
    async fn fetch(replay: &HttpReplay, method: &str, url: &str) -> (u16, Option<String>, Vec<u8>) {
        let client = ace_sdk::http::HttpClient::builder()
            .no_redirects()
            .build()
            .expect("a client");
        let local = replay.local_url(url);
        let request = match method {
            "GET" => client.get(&local),
            "POST" => client.post(&local),
            other => panic!("no {other} here"),
        };
        // hang guard: the client's own timeout bounds the request
        let response = client.send(request).await.expect("an answer");
        let status = response.status().as_u16();
        let content_type = response
            .headers()
            .get("content-type")
            .map(|value| value.to_str().expect("text").to_owned());
        let body = response.bytes().await.expect("a body").to_vec();
        (status, content_type, body)
    }

    fn answer(status: u16, content_type: &str, body: &[u8]) -> (u16, Option<String>, Vec<u8>) {
        (status, Some(content_type.to_owned()), body.to_vec())
    }

    #[tokio::test]
    async fn a_loaded_recording_is_served_as_it_was_recorded() {
        let replay = HttpReplay::serve(recorded()).await.expect("serves");
        assert_eq!(
            fetch(&replay, "GET", "https://api.example.com/items").await,
            answer(200, "application/json", b"{\"items\": [1]}\n")
        );
        // a URL recorded twice answers in order, then with its last answer again
        for expected in ["running", "done", "done"] {
            assert_eq!(
                fetch(&replay, "GET", "https://api.example.com/job").await,
                answer(200, "text/plain", expected.as_bytes())
            );
        }
        assert!(replay.unmatched().is_empty(), "{:?}", replay.unmatched());
    }

    #[tokio::test]
    async fn the_urls_in_the_bodies_of_chosen_responses_point_at_the_replay() {
        let replay = HttpReplay::serve(recorded().rewriting(&["https://api.example.com/links"]))
            .await
            .expect("serves");
        let next = replay.local_url("https://api.example.com/items?page=2");
        assert_eq!(
            fetch(&replay, "GET", "https://api.example.com/links").await,
            answer(
                200,
                "application/json",
                format!("{{\"next\": \"{next}\"}}\n").as_bytes()
            )
        );
    }

    #[tokio::test]
    async fn an_answer_replaces_every_recorded_answer_to_its_request() {
        let gone = Answer::new(404, "gone").content_type("text/plain");
        let recording = recorded().answer("GET", "https://api.example.com/job", gone);
        let replay = HttpReplay::serve(recording).await.expect("serves");
        for _ in 0..2 {
            assert_eq!(
                fetch(&replay, "GET", "https://api.example.com/job").await,
                answer(404, "text/plain", b"gone")
            );
        }
        // the rest of the recording is as it was
        assert_eq!(
            fetch(&replay, "GET", "https://api.example.com/items").await,
            answer(200, "application/json", b"{\"items\": [1]}\n")
        );
        assert!(replay.unmatched().is_empty(), "{:?}", replay.unmatched());
    }

    #[tokio::test]
    async fn an_added_answer_comes_after_those_recorded_for_its_request() {
        let recording = recorded()
            .add(
                "GET",
                "https://api.example.com/job",
                Answer::new(500, "failed").content_type("text/plain"),
            )
            .add(
                "POST",
                "https://api.example.com/jobs",
                Answer::new(201, "made").content_type("text/plain"),
            )
            // an answer to a request nothing was recorded for is added too
            .answer(
                "GET",
                "https://api.example.com/jobs/1",
                Answer::new(204, ""),
            );
        let replay = HttpReplay::serve(recording).await.expect("serves");
        for (status, body) in [
            (200, "running"),
            (200, "done"),
            (500, "failed"),
            (500, "failed"),
        ] {
            assert_eq!(
                fetch(&replay, "GET", "https://api.example.com/job").await,
                answer(status, "text/plain", body.as_bytes())
            );
        }
        assert_eq!(
            fetch(&replay, "POST", "https://api.example.com/jobs").await,
            answer(201, "text/plain", b"made")
        );
        assert_eq!(
            fetch(&replay, "GET", "https://api.example.com/jobs/1").await,
            (204, None, Vec::new())
        );
        assert!(replay.unmatched().is_empty(), "{:?}", replay.unmatched());
    }

    #[tokio::test]
    async fn a_recording_made_from_nothing_serves_what_was_added() {
        let recording = Recording::new()
            .add(
                "GET",
                "https://made.example.com/first",
                Answer::new(200, r#"{"next": "https://made.example.com/second"}"#)
                    .content_type("application/json"),
            )
            .rewriting(&["https://made.example.com/"]);
        let replay = HttpReplay::serve(recording).await.expect("serves");
        let second = replay.local_url("https://made.example.com/second");
        assert_eq!(
            fetch(&replay, "GET", "https://made.example.com/first").await,
            answer(
                200,
                "application/json",
                format!(r#"{{"next": "{second}"}}"#).as_bytes()
            )
        );
        assert!(replay.unmatched().is_empty(), "{:?}", replay.unmatched());
    }

    #[tokio::test]
    async fn a_request_nothing_answers_gets_a_404_and_is_noted() {
        let recording = recorded().without("GET", "https://api.example.com/items");
        let replay = HttpReplay::serve(recording).await.expect("serves");
        assert_eq!(
            fetch(&replay, "GET", "https://api.example.com/items").await,
            answer(404, "text/plain", b"not recorded")
        );
        // the request that failed when it was recorded isn't answered either
        assert_eq!(
            fetch(&replay, "POST", "https://api.example.com/refused").await,
            answer(404, "text/plain", b"not recorded")
        );
        assert_eq!(
            replay.unmatched(),
            [
                "GET https://api.example.com/items",
                "POST https://api.example.com/refused"
            ]
        );
    }

    #[test]
    fn a_recorded_answer_can_be_read_to_change_it() {
        let recording = recorded();
        assert_eq!(
            recording.recorded("GET", "https://api.example.com/job"),
            Some(&Answer::new(200, "running").content_type("text/plain"))
        );
        assert_eq!(
            recording.recorded("POST", "https://api.example.com/job"),
            None
        );
    }
}
