-- Clean-room Tier 2 post-load hook for lua/Lifts/Lift_Cabin.lua (VF-17, REQ-9).
-- Adds an idempotent fallback watchdog timer around Sound_Stop:OnFinish so
-- Cabin_GetTo_1 / Cabin_GetTo_2 always fires even if audio playback stalls or is evicted.

local BW_ARRIVAL_FALLBACK_TIMER = "BW_CabinArrivalFallback"
local BW_ARRIVAL_FALLBACK_MS = 1500

local bw_pending_floor = nil
local bw_arrival_notified = false

local function bw_safe_kill_timer(timer_name)
    if type(KillTimer) == "function" then
        KillTimer(timer_name)
    end
end

local function bw_ensure_portal_positions()
    if not portal_1_position then
        portal_1_position = A_GetPropertyV(portal_1_name, "Origin")
    end
    if not portal_2_position then
        portal_2_position = A_GetPropertyV(portal_2_name, "Origin")
    end
end

local function bw_deliver_arrival(target_floor)
    if bw_arrival_notified or bw_pending_floor ~= target_floor then
        return
    end
    bw_arrival_notified = true
    bw_pending_floor = nil
    bw_safe_kill_timer(BW_ARRIVAL_FALLBACK_TIMER)

    if target_floor == 1 then
        A_SendMessage2(lift_script_name, "cmd_do", "Cabin_GetTo_1()")
    elseif target_floor == 2 then
        A_SendMessage2(lift_script_name, "cmd_do", "Cabin_GetTo_2()")
    end
end

function BW_LiftCabin_ArrivalFallback()
    if bw_pending_floor ~= nil then
        bw_deliver_arrival(bw_pending_floor)
    end
end

local function bw_handle_arrival(target_floor)
    lift_pos = target_floor
    bw_ensure_portal_positions()

    bw_pending_floor = target_floor
    bw_arrival_notified = false
    bw_safe_kill_timer(BW_ARRIVAL_FALLBACK_TIMER)

    if type(SetTimer) == "function" then
        SetTimer(BW_ARRIVAL_FALLBACK_TIMER, "BW_LiftCabin_ArrivalFallback", BW_ARRIVAL_FALLBACK_MS, false, 0)
    end

    if Sound_Stop ~= nil then
        function Sound_Stop:OnFinish()
            bw_deliver_arrival(target_floor)
        end
        if target_floor == 1 then
            Sound_Stop:SetPosition(portal_1_position)
        else
            Sound_Stop:SetPosition(portal_2_position)
        end
        Sound_Stop:Play()
    end

    A_SendMessage(sound_name, "cmd_Hide")

    if Sound_Stop == nil then
        bw_deliver_arrival(target_floor)
    end
end

if type(BeginMove) == "function" and BeginMove ~= _bw_lift_cabin_begin_move_wrapper then
    local orig_begin_move = BeginMove
    _bw_lift_cabin_begin_move_wrapper = function(...)
        bw_pending_floor = nil
        bw_arrival_notified = false
        bw_safe_kill_timer(BW_ARRIVAL_FALLBACK_TIMER)
        return orig_begin_move(unpack(arg))
    end
    BeginMove = _bw_lift_cabin_begin_move_wrapper
end

function GetTo_1()
    bw_handle_arrival(1)
end

function GetTo_2()
    bw_handle_arrival(2)
end
