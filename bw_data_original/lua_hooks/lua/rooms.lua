-- Clean-room Tier 2 post-load hook for lua/Rooms.lua (VF-29, REQ-9).
-- Fixes missing (sensorDoor and not sensorRoom) transition and clears stale
-- sensorRoom/sensorDoor/lastsensorRoom state on teleport so player_team
-- reliably resets to 0 when leaving restricted rooms.

sensorRoom = sensorRoom or false
sensorDoor = sensorDoor or false
lastsensorRoom = lastsensorRoom or false

local function bw_is_player_visible()
    if type(get_bb_var) == "function" then
        return get_bb_var("ai_player_visible") == "1"
    end
    return false
end

local function bw_reset_player_team_leaving(preserve_visible_aggro)
    if type(console_cmd) ~= "function" then
        return
    end
    if bw_is_player_visible() then
        if preserve_visible_aggro then
            console_cmd("player_team 100; player_team 0")
        else
            console_cmd("player_team 0")
        end
    else
        console_cmd("player_team 1; player_team 0")
    end
end

function Player_Sensor(sensorName, left_entered)
    local is_inside = (left_entered == true)

    if sensorName == "Room" then
        sensorRoom = is_inside
    elseif sensorName == "Door" then
        sensorDoor = is_inside
        if sensorDoor then
            lastsensorRoom = sensorRoom
        end
    end

    if (not sensorDoor) and sensorRoom then
        if type(console_cmd) == "function" then
            console_cmd("player_team 100")
        end
    elseif (not sensorDoor) and (not sensorRoom) then
        lastsensorRoom = false
        if type(console_cmd) == "function" then
            console_cmd("player_team 0")
        end
    elseif sensorDoor and sensorRoom then
        if lastsensorRoom then
            bw_reset_player_team_leaving(true)
        elseif type(console_cmd) == "function" then
            console_cmd("player_team 0")
        end
    else
        -- sensorDoor and (not sensorRoom): player exited the room into the doorway.
        lastsensorRoom = false
        bw_reset_player_team_leaving(false)
    end
end

function PlayerTeleported()
    sensorRoom = false
    sensorDoor = false
    lastsensorRoom = false
    if type(console_cmd) == "function" then
        console_cmd("player_team 1; player_team 0")
    end
end
