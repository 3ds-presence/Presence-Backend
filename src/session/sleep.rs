// 3DS Presence — Discord Rich Presence for Nintendo 3DS
// Copyright (C) 2026 3DS Presence - LeonLeBreton
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as published
// by the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with this program.  If not, see <https://www.gnu.org/licenses/>.

use std::time::{Duration, Instant};

use uuid::Uuid;

use super::SessionManager;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogoutSleep {
    /// No `sleep` field in the request: legacy message, nothing retained.
    Omitted,
    /// `sleep=0`: explicit regular logout, nothing retained.
    Disabled,
    /// `sleep=1`: keep the current game so the activity clock can resume.
    Enabled,
}

impl LogoutSleep {
    pub const fn keep_game(self) -> bool {
        matches!(self, Self::Enabled)
    }

    pub(crate) const fn auth_fields(self) -> &'static [&'static str] {
        match self {
            Self::Omitted => &["logout"],
            Self::Disabled => &["logout&sleep=0"],
            Self::Enabled => &["logout&sleep=1"],
        }
    }
}

impl std::fmt::Display for LogoutSleep {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Omitted => "omitted",
            Self::Disabled => "disabled",
            Self::Enabled => "enabled",
        })
    }
}



pub struct SleepingGame {
    title_id: String,
    play_ms: i64,
    expires_at: Instant,
}

impl SessionManager {
    pub async fn save_sleeping_game(
        &self,
        uuid: &Uuid,
        title_id: String,
        play_ms: i64,
        retention_secs: u64,
    ) {
        let game = SleepingGame {
            title_id,
            play_ms,
            expires_at: Instant::now() + Duration::from_secs(retention_secs),
        };
        self.sleeping_games.lock().await.insert(*uuid, game);
    }

    /// Consume the snapshot saved by a "sleep" logout for `uuid`.
    pub async fn take_sleeping_play_ms(&self, uuid: &Uuid, title_id: Option<&str>) -> Option<i64> {
        let game = self.sleeping_games.lock().await.remove(uuid)?;
        if game.expires_at <= Instant::now() {
            log::debug!("evt=sleeping_game_expired uuid={uuid}");
            return None;
        }
        if title_id != Some(game.title_id.as_str()) {
            log::debug!(
                "evt=sleeping_game_discarded uuid={uuid} titleid={}",
                game.title_id
            );
            return None;
        }
        Some(game.play_ms)
    }

    /// Return UUIDs of sleeping-game snapshots whose retention delay elapsed.
    pub async fn get_expired_sleeping_games(&self) -> Vec<Uuid> {
        let now = Instant::now();
        self.sleeping_games
            .lock()
            .await
            .iter()
            .filter_map(|(uuid, game)| (game.expires_at <= now).then_some(*uuid))
            .collect()
    }

    /// Remove a sleeping-game snapshot by UUID.
    pub async fn remove_sleeping_game(&self, uuid: &Uuid) {
        self.sleeping_games.lock().await.remove(uuid);
    }
}
