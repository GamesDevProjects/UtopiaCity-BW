-- Clean-room Tier 2 post-load hook for lua/lift_city.lua (VF-24, REQ-9).
-- Kills stale ShuttleOnBusStop timers on boarding (sTeleported == "In") and
-- keeps both left/right shuttle doors (F_Door_L, F_Door_R) and stop teleports
-- cleanly synchronized across all four city stops.

local BW_DOOR_R = "City/Shuttle/Frame_newshuttle/F_Door_R"
local BW_DOOR_L = "City/Shuttle/Frame_newshuttle/F_Door_L"
local BW_SHUTTLE_FRAME = "City/Shuttle/Frame_newshuttle"
local BW_SHUTTLE_INTERIOR = "City/Shuttle/Frame_newshuttle/Mesh_Shuttle_Interior"
local BW_SHUTTLE_EXTERIOR = "City/Shuttle/Frame_newshuttle/Mesh_Shuttle_Exterior"
local BW_STOP_TIMER = "ShuttleOnBusStop"
local BW_STOP_WAIT_MS = 10000
local BW_BOARD_DEPART_MS = 1500
local BW_EXIT_DEPART_MS = 2000

local bw_stop_ranges = {
    Wheel = { 1, 4 },
    Gate = { 5, 8 },
    TV = { 9, 12 },
    Police = { 13, 16 }
}

local function bw_safe_kill_stop_timer()
    if type(KillTimer) == "function" then
        KillTimer(BW_STOP_TIMER)
    end
end

local function bw_safe_set_stop_timer(delay_ms)
    if type(SetTimer) == "function" then
        SetTimer(BW_STOP_TIMER, "ShuttleChooseNextBusStop", delay_ms, false, 0)
    end
end

local function bw_sync_stop_indices()
    local range = bw_stop_ranges[sBusStop]
    if range ~= nil then
        i = range[1]
        j = range[2]
        return
    end
    if type(i) ~= "number" or type(j) ~= "number" or i < 1 or j > 16 or i > j then
        i = 1
        j = 4
    end
end

local function bw_set_shuttle_doors(door_state)
    A_SendMessage2(BW_DOOR_R, "cmd_goto", door_state)
    A_SendMessage2(BW_DOOR_L, "cmd_goto", door_state)
end

local function bw_disable_all_stop_teleports()
    if type(BS) ~= "table" then
        return
    end
    for idx = 1, 16 do
        local actor = BS[idx]
        if actor ~= nil then
            A_SendMessage(actor, "cmd_turn_off")
        end
    end
end

local function bw_enable_current_stop_teleports()
    if type(BS) ~= "table" then
        return
    end
    for idx = i, j do
        local actor = BS[idx]
        if actor ~= nil then
            A_SendMessage(actor, "cmd_turn_on")
        end
    end
end

function Shuttle()
    bw_safe_kill_stop_timer()
    bw_sync_stop_indices()

    bw_disable_all_stop_teleports()
    bw_enable_current_stop_teleports()

    if sTeleported == "Out" then
        bw_set_shuttle_doors("Opened")
    else
        bw_set_shuttle_doors("Closed")
    end

    bw_safe_set_stop_timer(BW_STOP_WAIT_MS)
end

function Teleported()
    bw_sync_stop_indices()
    bw_disable_all_stop_teleports()
    bw_set_shuttle_doors("Closed")

    if sTeleported == "In" then
        bw_safe_kill_stop_timer()
        if type(console_cmd) == "function" then
            console_cmd("ai_botstop 1")
        end
        A_SendMessage(BW_SHUTTLE_INTERIOR, "cmd_turn_on")
        A_SendMessage(BW_SHUTTLE_EXTERIOR, "cmd_turn_off")
        sTeleported = "Out"
        bw_safe_set_stop_timer(BW_BOARD_DEPART_MS)
    else
        bw_safe_kill_stop_timer()
        if type(console_cmd) == "function" then
            console_cmd("ai_botstop 0")
        end
        A_SendMessage(BW_SHUTTLE_INTERIOR, "cmd_turn_off")
        A_SendMessage(BW_SHUTTLE_EXTERIOR, "cmd_turn_on")
        sTeleported = "In"
        bw_safe_set_stop_timer(BW_EXIT_DEPART_MS)
    end
end

function ShuttleChooseNextBusStop()
    bw_safe_kill_stop_timer()
    bw_sync_stop_indices()
    bw_set_shuttle_doors("Closed")
    bw_disable_all_stop_teleports()

    if sBusStop == "Wheel" then
        A_SendMessage2(BW_SHUTTLE_FRAME, "cmd_goto", "Gate")
        bShuttleDirectionForward = true
        return
    end

    if sBusStop == "Police" then
        A_SendMessage2(BW_SHUTTLE_FRAME, "cmd_goto", "TV")
        bShuttleDirectionForward = false
        return
    end

    if bShuttleDirectionForward then
        if sBusStop == "Gate" then
            A_SendMessage2(BW_SHUTTLE_FRAME, "cmd_goto", "TV")
        elseif sBusStop == "TV" then
            A_SendMessage2(BW_SHUTTLE_FRAME, "cmd_goto", "Police")
        end
    else
        if sBusStop == "TV" then
            A_SendMessage2(BW_SHUTTLE_FRAME, "cmd_goto", "Gate")
        elseif sBusStop == "Gate" then
            A_SendMessage2(BW_SHUTTLE_FRAME, "cmd_goto", "Wheel")
        end
    end
end
