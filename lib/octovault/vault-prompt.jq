# SPDX-License-Identifier: Apache-2.0
# A prompt selector belongs to one trigger. Drop the others on edits.
def selected_prompt:
  (if .open_on != "token" then del(.token_id) else . end)
  | if .open_on != "shortcut" then del(.shortcut) else . end;

# Before 1.6 a primary trigger and two reopen flags could coexist.
# Keep a primary trigger, otherwise prefer wake over every screen unlock.
# Older generic card triggers must be bound to a particular device first.
def saved_prompt:
  .open_on //= "manual"
  | if .open_on == "token" and (.token_id // "") == "" then .open_on = "manual"
    elif .open_on == "manual" and .prompt_after_resume == true then .open_on = "resume"
    elif .open_on == "manual" and .prompt_after_unlock == true then .open_on = "screen-unlock"
    else . end
  | del(.prompt_after_resume, .prompt_after_unlock)
  | selected_prompt;
