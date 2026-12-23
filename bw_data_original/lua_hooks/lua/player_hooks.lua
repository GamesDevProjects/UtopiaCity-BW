-- Clean-room Tier 2 post-load hook for lua/Player_Hooks.lua (REQ-9).
-- Resets stale death/briefing flags and restores the Escape menu binding
-- before invoking the stock OnPlayerCreated and OnAfterLoad handlers.

local function bw_reset_player_session_state()
    isGameOver = false
    if type(BW_SetCameraBriefingActive) == "function" then
        BW_SetCameraBriefingActive(false)
    end
    if type(console_cmd) == "function" then
        console_cmd("bind Escape gui_mainmenu")
    end
end

if type(OnPlayerCreated) == "function" and OnPlayerCreated ~= _bw_on_player_created_wrapper then
    local orig_on_player_created = OnPlayerCreated
    _bw_on_player_created_wrapper = function(...)
        bw_reset_player_session_state()
        return orig_on_player_created(unpack(arg))
    end
    OnPlayerCreated = _bw_on_player_created_wrapper
end

if type(OnAfterLoad) == "function" and OnAfterLoad ~= _bw_on_after_load_wrapper then
    local orig_on_after_load = OnAfterLoad
    _bw_on_after_load_wrapper = function(...)
        bw_reset_player_session_state()
        return orig_on_after_load(unpack(arg))
    end
    OnAfterLoad = _bw_on_after_load_wrapper
end
