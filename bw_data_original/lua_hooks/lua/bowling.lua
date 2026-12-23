-- Clean-room Tier 2 post-load hook for lua/Bowling.lua (VF-20, REQ-9).
-- Fixes lane 3/4 shared rack lockout, tracks explicit bw_ball_in_play[lane] so
-- CheckUsed() never resets UsedFrom while a try-0 ball is active, replaces strict
-- == 2 try checks with >= 2, separates del/on timers (Uboxes0X_del vs Uboxes0X_on),
-- guards getOn_0X against re-entrant triggers, and runs a 60s safety watchdog
-- that always restores Usable_balls_0X and resets UsedFrom = "none" if stalled.

local BW_SPAWN_WATCHDOG_MS = 60000
local BW_ROLL_WATCHDOG_MS = 12000
local BW_RESET_WATCHDOG_MS = 8000
local bw_lane_resetting = { false, false, false, false }
local bw_ball_in_play = { false, false, false, false }

local function bw_to_num(val)
    local n = tonumber(val)
    if n == nil then
        return 0
    end
    return n
end

local bw_lanes = {
    [1] = {
        get_pins = function() return TKegl01 end,
        get_sens = function() return TSens01 end,
        get_count = function() return bw_to_num(countK) end,
        set_count = function(v) countK = v end,
        get_tries = function() return bw_to_num(T01TryCount) end,
        set_tries = function(v) T01TryCount = v end,
        set_play_bk = function(v) T01PlayBK = v end,
        set_check_ball = function(v) T01CheckBall = v end,
        set_ball_ent = function(v) T01BallEnt = v end,
        get_ball_geton = function() return T01BallGetOn end,
        set_ball_geton = function(v) T01BallGetOn = v end,
        set_ph = function(v) T01PH = v end,
        restore_rack = function()
            if type(T01SetBalls) == "function" then
                T01SetBalls()
            end
        end,
        ball_actor = "Casino_bowling/Bowling/Tracks/track_01/UBox_U_Ball_01",
        usable_actor = "Casino_bowling/Bowling/Tracks/track_01/Usable_balls_01",
        kick_sound = "Casino_bowling/Bowling/Tracks/track_01/Static Sound_KickBall_01",
        sfx_del = 'eg_spawneffect "Casino_bowling/Bowling/Tracks/Sfx_Death" -18.55 -48.67 9.75',
        sfx_on = 'eg_spawneffect "Casino_bowling/Bowling/Tracks/Sfx_Death" -16.9008 -48.1574 -14.0914',
        timer_legacy = "Uboxes01_remove",
        timer_del = "Uboxes01_del",
        timer_on = "Uboxes01_on",
        timer_check = "T01Check_Ball",
        timer_hide = "hide_sound",
        timer_setballs = "t01setballs",
        timer_watchdog = "BW_BowlingWatchdog_01",
        fn_del = "Kegly_01_del",
        fn_on = "Kegly_01_on",
        fn_hide = "HideSound01",
        fn_setballs = "T01SetBalls",
        fn_watchdog = "BW_BowlingWatchdog_01_Fire",
        shared_rack = false
    },
    [2] = {
        get_pins = function() return TKegl02 end,
        get_sens = function() return TSens02 end,
        get_count = function() return bw_to_num(countK2) end,
        set_count = function(v) countK2 = v end,
        get_tries = function() return bw_to_num(T02TryCount) end,
        set_tries = function(v) T02TryCount = v end,
        set_play_bk = function(v) T02PlayBK = v end,
        set_check_ball = function(v) T02CheckBall = v end,
        set_ball_ent = function(v) T02BallEnt = v end,
        get_ball_geton = function() return T02BallGetOn end,
        set_ball_geton = function(v) T02BallGetOn = v end,
        set_ph = function(v) T02PH = v end,
        restore_rack = function()
            if type(T02SetBalls) == "function" then
                T02SetBalls()
            end
        end,
        ball_actor = "Casino_bowling/Bowling/Tracks/track_02/UBox_U_Ball_02",
        usable_actor = "Casino_bowling/Bowling/Tracks/track_02/Usable_balls_02",
        kick_sound = "Casino_bowling/Bowling/Tracks/track_02/Static Sound_KickBall_02",
        sfx_del = 'eg_spawneffect "Casino_bowling/Bowling/Tracks/Sfx_Death" -15.4 -48.67 9.75',
        sfx_on = 'eg_spawneffect "Casino_bowling/Bowling/Tracks/Sfx_Death" -13.8108 -48.1574 -14.0914',
        timer_legacy = "Uboxes02_remove",
        timer_del = "Uboxes02_del",
        timer_on = "Uboxes02_on",
        timer_check = "T02Check_Ball",
        timer_hide = "hide_sound2",
        timer_setballs = "T02setb",
        timer_watchdog = "BW_BowlingWatchdog_02",
        fn_del = "Kegly_02_del",
        fn_on = "Kegly_02_on",
        fn_hide = "HideSound02",
        fn_setballs = "T02SetBalls",
        fn_watchdog = "BW_BowlingWatchdog_02_Fire",
        shared_rack = false
    },
    [3] = {
        get_pins = function() return TKegl03 end,
        get_sens = function() return TSens03 end,
        get_count = function() return bw_to_num(countK3) end,
        set_count = function(v) countK3 = v end,
        get_tries = function() return bw_to_num(T03TryCount) end,
        set_tries = function(v) T03TryCount = v end,
        set_play_bk = function(v) T03PlayBK = v end,
        set_check_ball = function(v) T03CheckBall = v end,
        set_ball_ent = function(v) T03BallEnt = v end,
        get_ball_geton = function() return T03BallGetOn end,
        set_ball_geton = function(v) T03BallGetOn = v end,
        set_ph = function(v) T03PH = v end,
        restore_rack = function()
            if type(T03SetBalls) == "function" then
                T03SetBalls()
            end
        end,
        ball_actor = "Casino_bowling/Bowling/Tracks/track_03/UBox_U_Ball_03",
        usable_actor = "Casino_bowling/Bowling/Tracks/track_03/Usable_balls_03",
        kick_sound = "Casino_bowling/Bowling/Tracks/track_03/Static Sound_KickBall_03",
        sfx_del = 'eg_spawneffect "Casino_bowling/Bowling/Tracks/Sfx_Death" -12.25 -48.67 9.75',
        sfx_on = 'eg_spawneffect "Casino_bowling/Bowling/Tracks/Sfx_Death" -10.6801 -48.1574 -14.0914',
        timer_legacy = "Uboxes03_remove",
        timer_del = "Uboxes03_del",
        timer_on = "Uboxes03_on",
        timer_check = "T03Check_Ball",
        timer_hide = "hide_sound3",
        timer_setballs = "T03Sball",
        timer_watchdog = "BW_BowlingWatchdog_03",
        fn_del = "Kegly_03_del",
        fn_on = "Kegly_03_on",
        fn_hide = "HideSound03",
        fn_setballs = "T03SetBalls",
        fn_watchdog = "BW_BowlingWatchdog_03_Fire",
        shared_rack = true
    },
    [4] = {
        get_pins = function() return TKegl04 end,
        get_sens = function() return TSens04 end,
        get_count = function() return bw_to_num(countK4) end,
        set_count = function(v) countK4 = v end,
        get_tries = function() return bw_to_num(T04TryCount) end,
        set_tries = function(v) T04TryCount = v end,
        set_play_bk = function(v) T04PlayBK = v end,
        set_check_ball = function(v) T04CheckBall = v end,
        set_ball_ent = function(v) T04BallEnt = v end,
        get_ball_geton = function() return T04BallGetOn end,
        set_ball_geton = function(v) T04BallGetOn = v end,
        set_ph = function(v) T04PH = v end,
        restore_rack = function()
            if type(T04SetBalls) == "function" then
                T04SetBalls()
            end
        end,
        ball_actor = "Casino_bowling/Bowling/Tracks/track_04/UBox_U_Ball_04",
        usable_actor = "Casino_bowling/Bowling/Tracks/track_03/Usable_balls_03",
        kick_sound = "Casino_bowling/Bowling/Tracks/track_04/Static Sound_KickBall_04",
        sfx_del = 'eg_spawneffect "Casino_bowling/Bowling/Tracks/Sfx_Death" -9.18 -48.67 9.75',
        sfx_on = 'eg_spawneffect "Casino_bowling/Bowling/Tracks/Sfx_Death" -10.6801 -48.1574 -14.0914',
        timer_legacy = "Uboxes04_remove",
        timer_del = "Uboxes04_del",
        timer_on = "Uboxes04_on",
        timer_check = "T04Check_Ball",
        timer_hide = "hide_sound4",
        timer_setballs = "t04sBalls",
        timer_watchdog = "BW_BowlingWatchdog_04",
        fn_del = "Kegly_04_del",
        fn_on = "Kegly_04_on",
        fn_hide = "HideSound04",
        fn_setballs = "T04SetBalls",
        fn_watchdog = "BW_BowlingWatchdog_04_Fire",
        shared_rack = true
    }
}

local function bw_safe_kill_timer(timer_name)
    if type(KillTimer) == "function" then
        KillTimer(timer_name)
    end
end

local function bw_safe_set_timer(timer_name, fn_name, delay_ms)
    if type(SetTimer) == "function" then
        SetTimer(timer_name, fn_name, delay_ms, false, 0)
    end
end

local function bw_reset_pins_off(lane)
    local pins = lane.get_pins()
    if type(pins) ~= "table" then
        return
    end
    for idx = 1, 10 do
        local actor = pins[idx]
        if actor ~= nil then
            A_SendMessage(actor, "cmd_turn_off")
        end
    end
    for idx = 1, 10 do
        local actor = pins[idx]
        if actor ~= nil then
            A_SendMessage(actor, "cmd_goto_initial_position")
        end
    end
end

local function bw_reset_pins_on(lane)
    local pins = lane.get_pins()
    local sensors = lane.get_sens()
    if type(pins) == "table" then
        for idx = 1, 10 do
            local actor = pins[idx]
            if actor ~= nil then
                A_SendMessage(actor, "cmd_turn_on")
            end
        end
    end
    if type(sensors) == "table" then
        for idx = 1, 10 do
            local actor = sensors[idx]
            if actor ~= nil then
                A_SendMessage(actor, "cmd_turn_on")
            end
        end
    end
end

local function bw_arm_watchdog(lane_id, delay_ms)
    local lane = bw_lanes[lane_id]
    if lane == nil then
        return
    end
    local timeout_ms = delay_ms or BW_ROLL_WATCHDOG_MS
    bw_safe_kill_timer(lane.timer_watchdog)
    bw_safe_set_timer(lane.timer_watchdog, lane.fn_watchdog, timeout_ms)
end

local function bw_kegly_del(lane_id)
    local lane = bw_lanes[lane_id]
    if lane == nil then
        return
    end

    bw_safe_kill_timer(lane.timer_legacy)
    bw_safe_kill_timer(lane.timer_del)
    bw_safe_kill_timer(lane.timer_on)

    local knocked = lane.get_count()
    local tries = lane.get_tries()

    if knocked >= 10 then
        tries = 1
    end
    tries = tries + 1
    if tries >= 2 then
        knocked = 0
    end

    lane.set_tries(tries)
    lane.set_count(knocked)

    if knocked == 0 then
        bw_reset_pins_off(lane)
    end

    A_SendMessage(lane.ball_actor, "cmd_turn_off")
    A_SendMessage(lane.ball_actor, "cmd_goto_initial_position")

    if tries >= 2 and type(console_cmd) == "function" then
        console_cmd(lane.sfx_del)
    end

    bw_safe_set_timer(lane.timer_on, lane.fn_on, 900)
end

local function bw_kegly_on(lane_id)
    local lane = bw_lanes[lane_id]
    if lane == nil then
        return
    end

    bw_safe_kill_timer(lane.timer_legacy)
    bw_safe_kill_timer(lane.timer_on)
    bw_safe_kill_timer(lane.timer_watchdog)

    local knocked = lane.get_count()
    local tries = lane.get_tries()

    if knocked == 0 or tries >= 2 then
        bw_reset_pins_on(lane)
    end

    A_SendMessage(lane.usable_actor, "cmd_turn_on")
    lane.set_count(0)
    lane.set_play_bk(false)
    bw_lane_resetting[lane_id] = false
    bw_ball_in_play[lane_id] = false

    if tries >= 2 then
        lane.set_tries(0)
        if type(console_cmd) == "function" then
            console_cmd(lane.sfx_on)
        end
        bw_safe_set_timer(lane.timer_setballs, lane.fn_setballs, 900)
        if lane.shared_rack then
            UsedFrom = "none"
        end
    end
end

local function bw_get_on(lane_id)
    local lane = bw_lanes[lane_id]
    if lane == nil then
        return
    end

    if bw_lane_resetting[lane_id] then
        return
    end
    bw_lane_resetting[lane_id] = true

    bw_safe_kill_timer(lane.timer_check)
    bw_safe_kill_timer(lane.timer_legacy)
    bw_safe_kill_timer(lane.timer_del)
    bw_arm_watchdog(lane_id, BW_RESET_WATCHDOG_MS)

    lane.set_check_ball(false)
    lane.set_ball_ent(false)
    lane.set_ball_geton(true)
    lane.set_ph(false)

    bw_safe_set_timer(lane.timer_del, lane.fn_del, 1000)
end

local function bw_left_track(lane_id)
    local lane = bw_lanes[lane_id]
    if lane == nil then
        return
    end

    if lane.get_ball_geton() or bw_lane_resetting[lane_id] then
        bw_safe_set_timer(lane.timer_hide, lane.fn_hide, 500)
        return
    end

    lane.set_check_ball(true)
    A_SendMessage(lane.kick_sound, "cmd_hide")
    bw_get_on(lane_id)
end

local function bw_watchdog_recover(lane_id)
    local lane = bw_lanes[lane_id]
    if lane == nil then
        return
    end

    bw_safe_kill_timer(lane.timer_check)
    bw_safe_kill_timer(lane.timer_legacy)
    bw_safe_kill_timer(lane.timer_del)
    bw_safe_kill_timer(lane.timer_on)
    bw_safe_kill_timer(lane.timer_watchdog)

    A_SendMessage(lane.kick_sound, "cmd_hide")
    A_SendMessage(lane.ball_actor, "cmd_turn_off")
    A_SendMessage(lane.ball_actor, "cmd_goto_initial_position")

    bw_reset_pins_off(lane)
    bw_reset_pins_on(lane)

    lane.set_count(0)
    lane.set_tries(0)
    lane.set_play_bk(false)
    lane.set_check_ball(false)
    lane.set_ball_ent(false)
    lane.set_ball_geton(false)
    lane.set_ph(false)
    bw_lane_resetting[lane_id] = false
    bw_ball_in_play[lane_id] = false

    lane.restore_rack()
    A_SendMessage(lane.usable_actor, "cmd_turn_on")
    if lane.shared_rack then
        UsedFrom = "none"
    end
end

function BW_BowlingWatchdog_01_Fire()
    bw_watchdog_recover(1)
end

function BW_BowlingWatchdog_02_Fire()
    bw_watchdog_recover(2)
end

function BW_BowlingWatchdog_03_Fire()
    bw_watchdog_recover(3)
end

function BW_BowlingWatchdog_04_Fire()
    bw_watchdog_recover(4)
end

function Kegly_01_del()
    bw_kegly_del(1)
end

function Kegly_02_del()
    bw_kegly_del(2)
end

function Kegly_03_del()
    bw_kegly_del(3)
end

function Kegly_04_del()
    bw_kegly_del(4)
end

function Kegly_01_on()
    bw_kegly_on(1)
end

function Kegly_02_on()
    bw_kegly_on(2)
end

function Kegly_03_on()
    bw_kegly_on(3)
end

function Kegly_04_on()
    bw_kegly_on(4)
end

function getOn_01()
    bw_get_on(1)
end

function getOn_02()
    bw_get_on(2)
end

function getOn_03()
    bw_get_on(3)
end

function getOn_04()
    bw_get_on(4)
end

function LeftTrackSens_01()
    bw_left_track(1)
end

function LeftTrackSens_02()
    bw_left_track(2)
end

function LeftTrackSens_03()
    bw_left_track(3)
end

function LeftTrackSens_04()
    bw_left_track(4)
end

function CheckUsed()
    A_SendMessage("Casino_bowling/Bowling/Tracks/track_03/Usable_balls_03", "cmd_turn_off")

    if UsedFrom ~= "Track03" and UsedFrom ~= "Track04" then
        UsedFrom = "none"
    elseif UsedFrom == "Track03" then
        local tries3 = bw_to_num(T03TryCount)
        if (tries3 <= 0 or tries3 >= 2) and (not bw_lane_resetting[3]) and (not bw_ball_in_play[3]) then
            T03TryCount = 0
            UsedFrom = "none"
        end
    elseif UsedFrom == "Track04" then
        local tries4 = bw_to_num(T04TryCount)
        if (tries4 <= 0 or tries4 >= 2) and (not bw_lane_resetting[4]) and (not bw_ball_in_play[4]) then
            T04TryCount = 0
            UsedFrom = "none"
        end
    end

    if UsedFrom == "none" then
        if SetTrack4 then
            UsedFrom = "Track04"
        else
            UsedFrom = "Track03"
        end
    end

    if ((not SetTrack4) and UsedFrom == "Track04") or (SetTrack4 and UsedFrom == "Track03") then
        if type(console_cmd) == "function" then
            console_cmd("play_forbidden")
        end
        bw_safe_set_timer("Use03", "Use03TimerOn", 100)
        return
    end

    local active_lane = 3
    if UsedFrom == "Track04" then
        active_lane = 4
    end

    bw_lane_resetting[active_lane] = false
    bw_ball_in_play[active_lane] = true
    bw_arm_watchdog(active_lane, BW_SPAWN_WATCHDOG_MS)
    if type(useBalls_03_04) == "function" then
        useBalls_03_04()
    end
end

if type(useBalls_01) == "function" and useBalls_01 ~= _bw_use_balls_01_wrapper then
    local orig_use_balls_01 = useBalls_01
    _bw_use_balls_01_wrapper = function(...)
        bw_lane_resetting[1] = false
        bw_ball_in_play[1] = true
        bw_arm_watchdog(1, BW_SPAWN_WATCHDOG_MS)
        return orig_use_balls_01(unpack(arg))
    end
    useBalls_01 = _bw_use_balls_01_wrapper
end

if type(useBalls_02) == "function" and useBalls_02 ~= _bw_use_balls_02_wrapper then
    local orig_use_balls_02 = useBalls_02
    _bw_use_balls_02_wrapper = function(...)
        bw_lane_resetting[2] = false
        bw_ball_in_play[2] = true
        bw_arm_watchdog(2, BW_SPAWN_WATCHDOG_MS)
        return orig_use_balls_02(unpack(arg))
    end
    useBalls_02 = _bw_use_balls_02_wrapper
end

if type(BallGoOut_01) == "function" and BallGoOut_01 ~= _bw_ball_go_out_01_wrapper then
    local orig_ball_go_out_01 = BallGoOut_01
    _bw_ball_go_out_01_wrapper = function(...)
        bw_ball_in_play[1] = true
        bw_arm_watchdog(1, BW_ROLL_WATCHDOG_MS)
        return orig_ball_go_out_01(unpack(arg))
    end
    BallGoOut_01 = _bw_ball_go_out_01_wrapper
end

if type(BallGoOut_02) == "function" and BallGoOut_02 ~= _bw_ball_go_out_02_wrapper then
    local orig_ball_go_out_02 = BallGoOut_02
    _bw_ball_go_out_02_wrapper = function(...)
        bw_ball_in_play[2] = true
        bw_arm_watchdog(2, BW_ROLL_WATCHDOG_MS)
        return orig_ball_go_out_02(unpack(arg))
    end
    BallGoOut_02 = _bw_ball_go_out_02_wrapper
end

if type(BallGoOut_03) == "function" and BallGoOut_03 ~= _bw_ball_go_out_03_wrapper then
    local orig_ball_go_out_03 = BallGoOut_03
    _bw_ball_go_out_03_wrapper = function(...)
        bw_ball_in_play[3] = true
        bw_arm_watchdog(3, BW_ROLL_WATCHDOG_MS)
        return orig_ball_go_out_03(unpack(arg))
    end
    BallGoOut_03 = _bw_ball_go_out_03_wrapper
end

if type(BallGoOut_04) == "function" and BallGoOut_04 ~= _bw_ball_go_out_04_wrapper then
    local orig_ball_go_out_04 = BallGoOut_04
    _bw_ball_go_out_04_wrapper = function(...)
        bw_ball_in_play[4] = true
        bw_arm_watchdog(4, BW_ROLL_WATCHDOG_MS)
        return orig_ball_go_out_04(unpack(arg))
    end
    BallGoOut_04 = _bw_ball_go_out_04_wrapper
end
