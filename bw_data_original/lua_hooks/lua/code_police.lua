-- Clean-room Tier 2 post-load hook for lua/code_police.lua (VF-18, REQ-9).
-- Ensures both Police Office notebooks always re-enable cleanly and guards
-- 'gui goback' so it only closes an active code_police_01/code_police_02 popup
-- without popping an unrelated screen.

local BW_NB_OFFICE7 = "OFFICE_LEVEL/office7/Usable_NB_office7"
local BW_NB_BIGROOM = "OFFICE_LEVEL/big_room/Usable_NB"
local bw_active_code_screen = nil

UsedTimes = UsedTimes or 0
UsedFirst = UsedFirst or ""

local function bw_is_police_code_screen(screen_name)
    return screen_name == "code_police_01" or screen_name == "code_police_02"
end

local function bw_enable_notebooks()
    A_SendMessage(BW_NB_OFFICE7, "cmd_turn_on")
    A_SendMessage(BW_NB_BIGROOM, "cmd_turn_on")
end

local function bw_disable_notebooks()
    A_SendMessage(BW_NB_OFFICE7, "cmd_turn_off")
    A_SendMessage(BW_NB_BIGROOM, "cmd_turn_off")
end

local function bw_can_pop_code_screen(tracked_screen)
    if not bw_is_police_code_screen(tracked_screen) then
        return false
    end
    if isGameOver == true then
        return false
    end
    if type(Player_IsDead) == "function" and Player_IsDead() then
        return false
    end
    if type(GUI_GetActiveScreen) == "function" then
        local current_screen = GUI_GetActiveScreen()
        if not bw_is_police_code_screen(current_screen) then
            return false
        end
    end
    return true
end

function Used(UsedFrom)
    if type(KillTimer) == "function" then
        KillTimer("FirstUsed")
    end

    if UsedFrom == nil or UsedFrom == "" then
        bw_active_code_screen = nil
        bw_enable_notebooks()
        return
    end

    bw_disable_notebooks()

    UsedTimes = tonumber(UsedTimes) or 0
    UsedFirst = UsedFirst or ""

    local target_screen = "code_police_01"
    local pager_actor = nil

    if UsedFirst == "" then
        UsedFirst = UsedFrom
        target_screen = "code_police_01"
        pager_actor = "OFFICE_LEVEL/big_room/Pager_03_1"
    elseif UsedFirst == UsedFrom then
        target_screen = "code_police_01"
    else
        target_screen = "code_police_02"
        if UsedTimes == 0 then
            UsedTimes = 1
            pager_actor = "OFFICE_LEVEL/big_room/Pager_03_4"
        end
    end

    if bw_can_pop_code_screen(bw_active_code_screen) and type(console_cmd) == "function" then
        console_cmd("gui goback")
    end

    bw_active_code_screen = target_screen

    if type(console_cmd) == "function" then
        console_cmd("gui goto " .. target_screen)
        console_cmd("bot_behavior Player 2 0 0 100")
    end

    if type(SetTimer) == "function" then
        SetTimer("FirstUsed", "goBackGui", 1500, false, 0)
    else
        bw_active_code_screen = nil
        bw_enable_notebooks()
    end

    if pager_actor ~= nil then
        A_SendMessage(pager_actor, "cmd_print")
    end
end

function goBackGui()
    if type(KillTimer) == "function" then
        KillTimer("FirstUsed")
    end

    local tracked_screen = bw_active_code_screen
    bw_active_code_screen = nil

    bw_enable_notebooks()

    if bw_can_pop_code_screen(tracked_screen) and type(console_cmd) == "function" then
        console_cmd("gui goback")
    end
end
