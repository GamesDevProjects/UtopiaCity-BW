-- Clean-room Tier 2 post-load hook for environment/init.lua (VF-35).
-- Re-defines the play_cantuse console alias to use s_play instead of lua_exec.

if type(console_cmd) == "function" then
    console_cmd('alias play_cantuse "s_play sounds/menu/click_cant.wav"')
end
