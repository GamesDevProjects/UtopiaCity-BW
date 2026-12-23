-- Clean-room Tier 2 post-load hook for lua/Rooms.lua (VF-29, REQ-9).
-- Tracks bw_was_in_room so approaching a doorway from the corridor never emits
-- player_team 1 / player_team 0 churn, while leaving an actual restricted room
-- preserves vanilla visible-aggro parity and cleans up stale player_team 100.

sensorRoom = sensorRoom or false
sensorDoor = sensorDoor or false
lastsensorRoom = lastsensorRoom or false
bw_was_in_room = bw_was_in_room or ((not sensorDoor) and (sensorRoom == true))

local function bw_is_player_visible()
    if type(get_bb_var) == "function" then
        return get_bb_var("ai_player_visible") == "1"
    end
    return false
end

local function bw_reset_player_team_leaving()
    if type(console_cmd) ~= "function" then
        return
    end
    if bw_is_player_visible() then
        console_cmd("player_team 100; player_team 0")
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
        bw_was_in_room = true
        if type(console_cmd) == "function" then
            console_cmd("player_team 100")
        end
    elseif (not sensorDoor) and (not sensorRoom) then
        lastsensorRoom = false
        bw_was_in_room = false
        if type(console_cmd) == "function" then
            console_cmd("player_team 0")
        end
    elseif sensorDoor and sensorRoom then
        if lastsensorRoom then
            bw_was_in_room = false
            lastsensorRoom = false
            bw_reset_player_team_leaving()
        end
    else
        -- sensorDoor and (not sensorRoom): only clean up if the player actually left a room.
        if bw_was_in_room then
            bw_was_in_room = false
            lastsensorRoom = false
            bw_reset_player_team_leaving()
        end
    end
end

function PlayerTeleported()
    sensorRoom = false
    sensorDoor = false
    lastsensorRoom = false
    bw_was_in_room = false
    if type(console_cmd) == "function" then
        console_cmd("player_team 1; player_team 0")
    end
end
