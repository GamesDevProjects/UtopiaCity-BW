-- Clean-room Tier 2 post-load hook for lua/Lifts/Lift.lua (VF-17, REQ-9).
-- Restores floor_1_used parity in Cabin_GetTo_1, clears floor_1_used cleanly in
-- Cabin_Entered and Cabin_Used, and recovers in Cabin_Used when doors are already closed.

local function bw_open_cabin_for_floor(target_floor)
    if double == target_floor then
        A_SendMessage2(cabin_script_name, "cmd_do", "Do_Open_2()")
    else
        A_SendMessage2(cabin_script_name, "cmd_do", "Do_Open()")
    end
end

local function bw_safe_kill_timer(timer_name)
    if type(KillTimer) == "function" then
        KillTimer(timer_name)
    end
end

function Cabin_GetTo_1()
    lift_pos = 1

    if in_floor_1 or in_cabin or floor_1_used then
        A_SendMessage2(floor_1_script_name, "cmd_do", "Do_Open()")
        bw_open_cabin_for_floor(1)

        if floor_1_used and (not in_floor_1) then
            local close_delay = Floor_CLOSE_TIME or 2000
            SetTimer("Floor_1_CloseTimer", "Floor_1_Close", close_delay, false, 0)
        end
    end
end

function Cabin_Entered()
    A_SendMessage2(floor_2_script_name, "cmd_do", "Do_InCabin()")
    A_SendMessage2(floor_1_script_name, "cmd_do", "Do_InCabin()")

    in_cabin = true

    if floor_1_used then
        bw_safe_kill_timer("Floor_1_CloseTimer")
        A_SendMessage2(floor_1_script_name, "cmd_do", "Do_Close()")
        A_SendMessage2(cabin_script_name, "cmd_do", "Do_Close()")
        floor_1_used = false
    end

    if floor_2_used then
        bw_safe_kill_timer("Floor_2_CloseTimer")
        A_SendMessage2(floor_2_script_name, "cmd_do", "Do_Close()")
        A_SendMessage2(cabin_script_name, "cmd_do", "Do_Close()")
        floor_2_used = false
    end
end

function Cabin_Used()
    A_SendMessage2(floor_2_script_name, "cmd_do", "Do_InCabin()")
    A_SendMessage2(floor_1_script_name, "cmd_do", "Do_InCabin()")

    bw_safe_kill_timer("Floor_1_CloseTimer")
    bw_safe_kill_timer("Floor_2_CloseTimer")

    floor_1_used = false
    floor_2_used = false
    in_cabin = true

    local current_floor_script = floor_1_script_name
    local current_floor_closed = floor_1_closed
    local next_floor_cmd = "2"

    if lift_pos == 2 then
        current_floor_script = floor_2_script_name
        current_floor_closed = floor_2_closed
        next_floor_cmd = "1"
    end

    if (not cabin_closed) or (not current_floor_closed) then
        if not cabin_closed then
            A_SendMessage2(cabin_script_name, "cmd_do", "Do_Close()")
        end
        if not current_floor_closed then
            A_SendMessage2(current_floor_script, "cmd_do", "Do_Close()")
        end
    else
        A_SendMessage2(cabin_name, "cmd_goto", next_floor_cmd)
    end
end
