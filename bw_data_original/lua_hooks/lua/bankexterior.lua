-- Clean-room Tier 2 post-load hook for lua/BankExterior.lua (VF-29, REQ-9).
-- Ensures player_team resets to 0 whenever the player leaves the restricted
-- Bank exterior sensor, preventing stale player_team 100 aggro outside.

sensorExterior = sensorExterior or false
sensorDoor = sensorDoor or false

function Player_Sensor(sensorName, left_entered)
    local is_inside = (left_entered == true)

    if sensorName == "Exterior" then
        sensorExterior = is_inside
    elseif sensorName == "Door" then
        sensorDoor = is_inside
    end

    if type(console_cmd) ~= "function" then
        return
    end

    if sensorExterior and (not sensorDoor) then
        console_cmd("player_team 100")
    else
        console_cmd("player_team 0")
    end
end
