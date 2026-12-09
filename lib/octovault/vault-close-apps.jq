# SPDX-License-Identifier: Apache-2.0
# Missing selections predate application-aware close. Older group names can
# coexist with individual applications when an older CLI edits a newer record.
def close_app_ids:
  (if has("close_apps") then .close_apps else [] end)
  | select(type == "array" and length <= 6 and length == (unique | length) and
           all(.[]; IN("firefox", "chrome", "chromium", "ptyxis", "browsers", "terminals")))
  | map(if . == "browsers" then "firefox", "chrome", "chromium"
        elif . == "terminals" then "ptyxis" else . end) as $selected
  | ["firefox", "chrome", "chromium", "ptyxis"]
  | map(select(. as $id | $selected | index($id) != null));
