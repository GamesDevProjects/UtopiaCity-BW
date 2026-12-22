include("game")
include("gui")

local toggle = GUI_ControlDisable
if Game_IsLoadEnabled() then
    toggle = GUI_ControlEnable
end
toggle("gameover", "txt_load_game")
toggle("gameover", "bt_load")
