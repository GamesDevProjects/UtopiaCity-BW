-- Clean-room Tier 2 post-load hook for lua/AI/AI_functions.lua (VF-29, REQ-9).
-- Fixes the hardcoded English LoadedLevel == "Club" check to use localized
-- Game_Translate("Game_Vars", "Club"), disables periodic unprovoked civilian-massacre
-- SetWar() timers cleanly without arming dead WarTimer loops, and preserves explicit
-- manual debug OnGameEvent("War") behavior when invoked via console.

local bw_manual_war_event = false

local function bw_is_club_level()
    local loaded_level = Game_GetVar("LoadedLevel")
    local translated_club = Game_Translate("Game_Vars", "Club")
    if loaded_level ~= nil and translated_club ~= nil and translated_club ~= "" then
        if loaded_level == translated_club then
            return true
        end
    end
    if loaded_level == "Club" then
        return true
    end
    local loaded_level_str = Game_GetVar("LoadedLevelString")
    if loaded_level_str == "club" then
        return true
    end
    return false
end

local function bw_safe_kill_war_timer()
    if type(KillTimer) == "function" then
        KillTimer("WarTimer")
    end
end

-- Periodic ambient SetWar() timers are disabled unconditionally (0 story uses
-- across all levels); the localized RU Club check guards manual OnGameEvent("War").
function SetWar()
    bw_safe_kill_war_timer()
    Game_SetVar("War", false)
end

if type(fWar) == "function" and fWar ~= _bw_ai_fwar_wrapper then
    local orig_fwar = fWar
    _bw_ai_fwar_wrapper = function(...)
        if not bw_manual_war_event then
            bw_safe_kill_war_timer()
            Game_SetVar("War", false)
            return
        end
        bw_manual_war_event = false
        if bw_is_club_level() then
            bw_safe_kill_war_timer()
            Game_SetVar("War", false)
            return
        end
        return orig_fwar(unpack(arg))
    end
    fWar = _bw_ai_fwar_wrapper
end

if type(OnGameEvent) == "function" and OnGameEvent ~= _bw_ai_on_game_event_wrapper then
    local orig_on_game_event = OnGameEvent
    _bw_ai_on_game_event_wrapper = function(...)
        if arg[1] == "War" then
            bw_manual_war_event = true
            local r1, r2, r3 = orig_on_game_event(unpack(arg))
            bw_manual_war_event = false
            return r1, r2, r3
        end
        return orig_on_game_event(unpack(arg))
    end
    OnGameEvent = _bw_ai_on_game_event_wrapper
end
