//! A GitHub and a GitLab with memory: who may use what, by ID, so a test can rename an account
//! or a repository, accept an invitation, or lose an answer on the way, as an attacker or an
//! outage would, and then look at what access is left.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use laravel::http::client::{self, FakeResponse, HttpFake, Request};
use laravel::testing::prelude::json;
use serde_json::Value;

use super::{answer, ok, route_of, status};

/// What access is to, by ID.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Place {
    Repo(i64),
    Team(i64),
}

/// Who has it, by ID.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Who {
    User(i64),
    Team(i64),
}

pub const OCTOCAT: Who = Who::User(12);
pub const API: Place = Place::Repo(3);
pub const ONCALL: Place = Place::Team(9);

/// Invitations to a repository: their ID, repository, user and role.
type RepoInvitation = (i64, i64, i64, String);

pub struct State {
    pub users: BTreeMap<i64, String>,
    /// By their paths, as in `acme/api`.
    pub repos: BTreeMap<i64, String>,
    pub teams: BTreeMap<i64, String>,
    /// Who's in the organization.
    pub members: BTreeSet<i64>,
    /// Who has been invited to the whole organization.
    pub invited: BTreeSet<i64>,
    pub access: BTreeMap<(Place, Who), String>,
    pub invitations: Vec<RepoInvitation>,
}

impl State {
    /// Every invitation to a repository is accepted.
    pub fn accept_invitations(&mut self) {
        for (_, repo, user, role) in std::mem::take(&mut self.invitations) {
            self.access
                .insert((Place::Repo(repo), Who::User(user)), role);
        }
    }
}

type Before = Box<dyn FnMut(&str, &mut State) -> Option<FakeResponse> + Send>;
type After = Box<dyn FnMut(&str, &mut State) -> Option<FakeResponse> + Send>;

/// The host. Clones share it, as servers share the real one.
#[derive(Clone)]
pub struct Host {
    state: Arc<Mutex<State>>,
    before: Arc<Mutex<Option<Before>>>,
    after: Arc<Mutex<Option<After>>>,
    sent: Arc<Mutex<Vec<String>>>,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn id_of(names: &BTreeMap<i64, String>, name: &str) -> Option<i64> {
    names
        .iter()
        .find(|(id, known)| known.eq_ignore_ascii_case(name) || id.to_string() == name)
        .map(|(id, _)| *id)
}

fn missing() -> FakeResponse {
    answer(404, json!({ "message": "Not Found" }))
}

fn decode(segment: &str) -> String {
    let mut decoded = Vec::new();
    let mut bytes = segment.bytes();
    while let Some(byte) = bytes.next() {
        if byte == b'%' {
            let hex: Vec<u8> = bytes.by_ref().take(2).collect();
            let hex = std::str::from_utf8(&hex).unwrap();
            decoded.push(u8::from_str_radix(hex, 16).unwrap());
        } else {
            decoded.push(byte);
        }
    }
    String::from_utf8(decoded).unwrap()
}

impl Default for Host {
    fn default() -> Self {
        let names =
            |names: &[(i64, &str)]| names.iter().map(|(id, n)| (*id, (*n).to_owned())).collect();
        Self {
            state: Arc::new(Mutex::new(State {
                users: names(&[(12, "octocat"), (13, "hubot"), (14, "outsider")]),
                repos: names(&[(3, "acme/api"), (4, "acme/web"), (5, "acme/sub/deep")]),
                teams: names(&[(9, "acme/oncall"), (10, "acme/sre")]),
                members: BTreeSet::from([12, 13]),
                invited: BTreeSet::new(),
                access: BTreeMap::new(),
                invitations: Vec::new(),
            })),
            before: Arc::default(),
            after: Arc::default(),
            sent: Arc::default(),
        }
    }
}

impl Host {
    pub fn state(&self) -> MutexGuard<'_, State> {
        lock(&self.state)
    }

    pub fn access(&self, place: Place, who: Who) -> Option<String> {
        self.state().access.get(&(place, who)).cloned()
    }

    pub fn give(&self, place: Place, who: Who, role: &str) {
        self.state().access.insert((place, who), role.to_owned());
    }

    /// Answer in the host's place, before it acts.
    pub fn before(
        &self,
        hook: impl FnMut(&str, &mut State) -> Option<FakeResponse> + Send + 'static,
    ) {
        *lock(&self.before) = Some(Box::new(hook));
    }

    /// Change what it holds, or lose its answer, after it acted.
    pub fn after(
        &self,
        hook: impl FnMut(&str, &mut State) -> Option<FakeResponse> + Send + 'static,
    ) {
        *lock(&self.after) = Some(Box::new(hook));
    }

    /// The requests it got, from every server.
    pub fn sent(&self) -> Vec<String> {
        lock(&self.sent).clone()
    }

    pub fn count(&self, prefix: &str) -> usize {
        self.sent()
            .iter()
            .filter(|route| route.starts_with(prefix))
            .count()
    }

    /// Answer this application's requests, to GitHub and to any GitLab.
    #[must_use = "the fake answers only while it's kept"]
    pub fn serve(&self) -> HttpFake {
        let host = self.clone();
        client::fake().with("*", move |request: &Request| host.answer(request))
    }

    fn answer(&self, request: &Request) -> FakeResponse {
        let route = route_of(request);
        lock(&self.sent).push(route.clone());
        let mut state = self.state();
        if let Some(hook) = lock(&self.before).as_mut()
            && let Some(response) = hook(&route, &mut state)
        {
            return response;
        }
        let (method, path) = route.split_once(' ').unwrap();
        let (path, query) = path.split_once('?').unwrap_or((path, ""));
        let segments: Vec<String> = path.split('/').skip(1).map(decode).collect();
        let segments: Vec<&str> = segments.iter().map(String::as_str).collect();
        let body: Value = request.json().unwrap_or_default();
        let response = match segments.as_slice() {
            ["api", "v4", rest @ ..] => gitlab(&mut state, method, rest, query, &body),
            rest => github(&mut state, method, rest, query, &body),
        };
        if let Some(hook) = lock(&self.after).as_mut()
            && let Some(response) = hook(&route, &mut state)
        {
            return response;
        }
        response
    }
}

fn github(
    state: &mut State,
    method: &str,
    path: &[&str],
    query: &str,
    body: &Value,
) -> FakeResponse {
    let user = |state: &State, login: &str| {
        // GitHub finds a user by login only...
        state
            .users
            .iter()
            .find(|(_, known)| known.eq_ignore_ascii_case(login))
            .map(|(id, _)| *id)
    };
    let repo = |state: &State, id: i64| {
        let path = &state.repos[&id];
        let (owner, name) = path.split_once('/').unwrap();
        ok(json!({ "id": id, "name": name, "full_name": path, "owner": { "login": owner } }))
    };
    let team = |state: &State, id: i64| {
        let slug = state.teams[&id].split_once('/').unwrap().1.to_owned();
        json!({ "id": id, "slug": slug, "name": slug })
    };
    let role = |body: &Value| match body["permission"].as_str().unwrap() {
        "pull" => "read".to_owned(),
        "push" => "write".to_owned(),
        role => role.to_owned(),
    };
    match (method, path) {
        ("GET", ["users", login]) => user(state, login).map_or_else(missing, |id| {
            ok(json!({ "id": id, "login": state.users[&id] }))
        }),
        ("GET", ["user", id]) => {
            let id = id.parse().unwrap();
            state
                .users
                .get(&id)
                .map_or_else(missing, |login| ok(json!({ "id": id, "login": login })))
        }
        ("GET", ["repositories", id]) => {
            let id = id.parse().unwrap();
            if state.repos.contains_key(&id) {
                repo(state, id)
            } else {
                missing()
            }
        }
        ("GET", ["orgs", _, "members"]) => ok(state
            .members
            .iter()
            .map(|id| json!({ "id": id, "login": state.users[id] }))
            .collect::<Vec<_>>()
            .into()),
        // A member only, while `memberships` below takes an invitation back too, as GitHub says...
        ("DELETE", ["orgs", _, "members", login]) => match user(state, login) {
            Some(id) if state.members.remove(&id) => status(204),
            _ => missing(),
        },
        ("DELETE", ["orgs", _, "memberships", login]) => match user(state, login) {
            Some(id) if state.members.remove(&id) | state.invited.remove(&id) => status(204),
            _ => missing(),
        },
        ("GET", ["orgs", org, "memberships", login]) => match user(state, login) {
            Some(id) if state.members.contains(&id) => {
                ok(json!({ "state": "active", "role": "member", "organization": { "login": org } }))
            }
            _ => missing(),
        },
        ("GET", ["orgs", org, "teams"]) => ok(state
            .teams
            .iter()
            .filter(|(_, path)| path.starts_with(&format!("{org}/")))
            .map(|(id, _)| team(state, *id))
            .collect::<Vec<_>>()
            .into()),
        (method, ["orgs", org, "teams", slug, rest @ ..]) => {
            let Some(id) = id_of(&state.teams, &format!("{org}/{slug}")) else {
                return missing();
            };
            match (method, rest) {
                ("GET", []) => ok(team(state, id)),
                ("GET", ["members"]) => {
                    let members: Vec<Value> = state
                        .access
                        .iter()
                        .filter(|((place, _), role)| {
                            *place == Place::Team(id) && query.contains(&format!("role={role}&"))
                        })
                        .filter_map(|((_, who), _)| match who {
                            Who::User(id) => Some(json!({ "id": id, "login": state.users[id] })),
                            Who::Team(_) => None,
                        })
                        .collect();
                    ok(members.into())
                }
                (method, ["memberships", login]) => {
                    let Some(user) = user(state, login) else {
                        return missing();
                    };
                    let key = (Place::Team(id), Who::User(user));
                    if method == "GET" {
                        return state.access.get(&key).map_or_else(missing, |role| {
                            ok(json!({ "state": "active", "role": role }))
                        });
                    }
                    if method == "DELETE" {
                        return state
                            .access
                            .remove(&key)
                            .map_or_else(missing, |_| status(204));
                    }
                    if !state.members.contains(&user) {
                        // As GitHub does, for the whole organization...
                        state.invited.insert(user);
                        return ok(json!({ "state": "pending" }));
                    }
                    let role = body["role"].as_str().unwrap().to_owned();
                    state.access.insert(key, role);
                    ok(json!({ "state": "active" }))
                }
                (method, ["repos", owner, name]) => {
                    let Some(repo) = id_of(&state.repos, &format!("{owner}/{name}")) else {
                        return missing();
                    };
                    let key = (Place::Repo(repo), Who::Team(id));
                    if method == "DELETE" {
                        return state
                            .access
                            .remove(&key)
                            .map_or_else(missing, |_| status(204));
                    }
                    state.access.insert(key, role(body));
                    status(204)
                }
                _ => missing(),
            }
        }
        (method, ["repos", owner, name, rest @ ..]) => {
            let Some(id) = id_of(&state.repos, &format!("{owner}/{name}")) else {
                return missing();
            };
            let held = |state: &State| -> Vec<(Who, String)> {
                state
                    .access
                    .iter()
                    .filter(|((place, _), _)| *place == Place::Repo(id))
                    .map(|((_, who), role)| (*who, role.clone()))
                    .collect()
            };
            match (method, rest) {
                ("GET", []) => repo(state, id),
                ("GET", ["collaborators"]) => ok(held(state)
                    .into_iter()
                    .filter_map(|(who, role)| match who {
                        Who::User(id) => Some(
                            json!({ "id": id, "login": state.users.get(&id), "role_name": role }),
                        ),
                        Who::Team(_) => None,
                    })
                    .collect::<Vec<_>>()
                    .into()),
                ("GET", ["teams"]) => ok(held(state)
                    .into_iter()
                    .filter_map(|(who, role)| match who {
                        Who::Team(id) => {
                            let mut team = team(state, id);
                            team["permission"] = role.into();
                            Some(team)
                        }
                        Who::User(_) => None,
                    })
                    .collect::<Vec<_>>()
                    .into()),
                ("GET", ["invitations"]) => ok(state
                    .invitations
                    .iter()
                    .filter(|(_, repo, ..)| *repo == id)
                    .map(|(invitation, _, user, _)| {
                        json!({
                            "id": invitation,
                            "invitee": { "id": user, "login": state.users[user] },
                        })
                    })
                    .collect::<Vec<_>>()
                    .into()),
                ("DELETE", ["invitations", invitation]) => {
                    let before = state.invitations.len();
                    state
                        .invitations
                        .retain(|(id, ..)| id.to_string() != *invitation);
                    if state.invitations.len() < before {
                        status(204)
                    } else {
                        missing()
                    }
                }
                (method, ["collaborators", login]) => {
                    let Some(user) = user(state, login) else {
                        return missing();
                    };
                    let key = (Place::Repo(id), Who::User(user));
                    if method == "DELETE" {
                        state.access.remove(&key);
                        return status(204);
                    }
                    if !state.members.contains(&user) && !state.access.contains_key(&key) {
                        state
                            .invitations
                            .retain(|(_, repo, invitee, _)| (*repo, *invitee) != (id, user));
                        state.invitations.push((100 + user, id, user, role(body)));
                        return answer(201, json!({ "id": 100 + user }));
                    }
                    state.access.insert(key, role(body));
                    status(204).header("x-github-request-id", "PUT-1")
                }
                _ => missing(),
            }
        }
        _ => missing(),
    }
}

/// GitLab's levels are kept as they're numbered.
fn gitlab(
    state: &mut State,
    method: &str,
    path: &[&str],
    query: &str,
    body: &Value,
) -> FakeResponse {
    let member = |state: &State, place: Place| -> FakeResponse {
        ok(state
            .access
            .iter()
            .filter(|((at, _), _)| *at == place)
            .filter_map(|((_, who), level)| match who {
                Who::User(id) => Some(json!({
                    "id": id,
                    "username": state.users[id],
                    "access_level": level.parse::<u16>().unwrap(),
                })),
                Who::Team(_) => None,
            })
            .collect::<Vec<_>>()
            .into())
    };
    let level = |body: &Value, key: &str| body[key].to_string();
    let (place, rest) = match path {
        ["users"] => {
            let name = query.strip_prefix("username=").unwrap();
            return ok(state
                .users
                .iter()
                .filter(|(_, known)| known.eq_ignore_ascii_case(name))
                .map(|(id, username)| json!({ "id": id, "username": username }))
                .collect::<Vec<_>>()
                .into());
        }
        ["projects", project, rest @ ..] => {
            let Some(id) = id_of(&state.repos, project) else {
                return missing();
            };
            (Place::Repo(id), rest)
        }
        ["groups", group, rest @ ..] => {
            let Some(id) = id_of(&state.teams, group) else {
                return missing();
            };
            (Place::Team(id), rest)
        }
        _ => return missing(),
    };
    match (method, rest, place) {
        ("GET", [], Place::Repo(id)) => ok(json!({
            "id": id,
            "path_with_namespace": state.repos[&id],
            "shared_with_groups": state.access.iter().filter_map(|((at, who), level)| match who {
                Who::Team(group) if *at == place => Some(json!({
                    "group_id": group,
                    "group_full_path": state.teams[group],
                    "group_access_level": level.parse::<u16>().unwrap(),
                })),
                _ => None,
            }).collect::<Vec<_>>(),
        })),
        ("GET", [], Place::Team(id)) => ok(json!({ "id": id, "full_path": state.teams[&id] })),
        ("GET", ["members"], _) => member(state, place),
        ("POST", ["members"], _) => {
            let key = (place, Who::User(body["user_id"].as_i64().unwrap()));
            if state.access.contains_key(&key) {
                return answer(409, json!({ "message": "Member already exists" }));
            }
            state.access.insert(key, level(body, "access_level"));
            answer(201, json!({}))
        }
        ("PUT", ["members", user], _) => {
            let key = (place, Who::User(user.parse().unwrap()));
            state.access.insert(key, level(body, "access_level"));
            ok(json!({}))
        }
        ("DELETE", ["members", user], _) => state
            .access
            .remove(&(place, Who::User(user.parse().unwrap())))
            .map_or_else(missing, |_| status(204)),
        ("POST", ["share"], _) => {
            let key = (place, Who::Team(body["group_id"].as_i64().unwrap()));
            if state.access.contains_key(&key) {
                return answer(409, json!({ "message": "already shared" }));
            }
            state.access.insert(key, level(body, "group_access"));
            answer(201, json!({}))
        }
        ("DELETE", ["share", group], _) => state
            .access
            .remove(&(place, Who::Team(group.parse().unwrap())))
            .map_or_else(missing, |_| status(204)),
        _ => missing(),
    }
}
