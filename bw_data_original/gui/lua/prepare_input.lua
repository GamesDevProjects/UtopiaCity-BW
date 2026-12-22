include("gui")

local sens = tonumber(get_bb_var("in_mouseSensitivity")) or 8
local pos = math.floor((sens - 0.5) * 4 + 0.5)
if pos < 0 then pos = 0 elseif pos > 100 then pos = 100 end

GUI_SetChunk("mouse/smooth", "int", pos)
GUI_ControlSetCheck("start_input", "mouseinvert", get_bb_var("in_mouseInvert") == "1")
GUI_ControlSetCheck("start_input", "enablejoystick", get_bb_var("in_enableJoystick") == "1")
