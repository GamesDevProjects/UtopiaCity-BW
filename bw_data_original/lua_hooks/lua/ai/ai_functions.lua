-- Clean-room Tier 2 post-load hook for lua/AI/AI_functions.lua (VF-29, REQ-9).
-- Fixes the hardcoded English LoadedLevel == "Club" check to use localized
-- Game_Translate("Game_Vars", "Club") and guards fWar() so random civilian
-- massacres do not trigger erroneously while preserving campaign stability.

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

function SetWar()
    if bw_is_club_level() or (not Game_GetVar("WarPossible")) or (not Game_GetVar("use_new")) then
        bw_safe_kill_war_timer()
        return
    end

    local delay = nil
    if type(CalculateDelay) == "function" then
        delay = CalculateDelay()
    else
        delay = tonumber(Game_Translate("Game_Vars", "WarDelay"))
    end

    if type(delay) == "number" and delay > 0 and type(SetTimer) == "function" then
        SetTimer("WarTimer", "fWar", delay, false, 0)
    end
end

function fWar()
    bw_safe_kill_war_timer()

    if type(War) ~= "table" then
        War = { NPC_List = { size = 0 }, PoliceCount = 0, NumberOfCalls = 0 }
    end

    War.PoliceCount = 0
    War.NPC_List = { size = 0 }

    -- Guard against erroneous civilian massacres (bot_behavior ... 2 0 0 4)
    -- in Club, tutorial, or ambient hub peace states while keeping campaign
    -- War state clean and predictable.
    if bw_is_club_level() then
        Game_SetVar("War", false)
        return
    end
    if (not Game_GetVar("WarPossible")) or (not Game_GetVar("use_new")) or Game_GetVar("in_tutorial") then
        Game_SetVar("War", false)
        return
    end
    if (not Game_GetVar("Player_Was_Red")) or (not Game_GetVar("Peace_State")) or Game_GetVar("War") then
        return
    end
    if Game_GetVar("Player_State") ~= "green" then
        return
    end

    Game_SetVar("War", false)
end
