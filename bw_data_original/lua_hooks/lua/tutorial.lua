-- Clean-room Tier 2 post-load hook for lua/tutorial.lua (REQ-9).
-- Fixes the Lamp_1Arrow/Lamp_2Arrow variable name typos to stay synchronized
-- with Lamp1_Arrow/Lamp2_Arrow and enforces EN->RU quoting parity for
-- 'bind escape "game shut_up"' in ShowGUI_Pager_1.

if type(Show_Daisy_Shoot) == "function" and Show_Daisy_Shoot ~= _bw_show_daisy_shoot_wrapper then
    local orig_show_daisy_shoot = Show_Daisy_Shoot
    _bw_show_daisy_shoot_wrapper = function(...)
        local results = { orig_show_daisy_shoot(unpack(arg)) }
        Lamp1_Arrow = true
        Lamp_1Arrow = nil
        return unpack(results)
    end
    Show_Daisy_Shoot = _bw_show_daisy_shoot_wrapper
end

if type(Hit_Bottle) == "function" and Hit_Bottle ~= _bw_hit_bottle_wrapper then
    local orig_hit_bottle = Hit_Bottle
    _bw_hit_bottle_wrapper = function(...)
        local prev_lamp2_typo = Lamp_2Arrow
        Lamp_2Arrow = Lamp2_Arrow
        local results = { orig_hit_bottle(unpack(arg)) }
        Lamp_2Arrow = prev_lamp2_typo
        return unpack(results)
    end
    Hit_Bottle = _bw_hit_bottle_wrapper
end

if type(turn_on_sensor) == "function" and turn_on_sensor ~= _bw_turn_on_sensor_wrapper then
    local orig_turn_on_sensor = turn_on_sensor
    _bw_turn_on_sensor_wrapper = function(...)
        local prev_lamp2_typo = Lamp_2Arrow
        Lamp_2Arrow = Lamp2_Arrow
        local results = { orig_turn_on_sensor(unpack(arg)) }
        Lamp_2Arrow = prev_lamp2_typo
        return unpack(results)
    end
    turn_on_sensor = _bw_turn_on_sensor_wrapper
end

if type(ShowGUI_Pager_1) == "function" and ShowGUI_Pager_1 ~= _bw_show_gui_pager_1_wrapper then
    local orig_show_gui_pager_1 = ShowGUI_Pager_1
    _bw_show_gui_pager_1_wrapper = function(...)
        local results = { orig_show_gui_pager_1(unpack(arg)) }
        if type(console_cmd) == "function" then
            console_cmd('bind escape "game shut_up"')
        end
        return unpack(results)
    end
    ShowGUI_Pager_1 = _bw_show_gui_pager_1_wrapper
end
