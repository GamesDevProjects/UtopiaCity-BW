-- Clean-room Tier 2 post-load hook for lua/items.lua (REQ-9).
-- Fixes OnPickGreatItem so the non-player bot branch forwards (name, origin)
-- to PlayInfodiskBotEffect instead of calling it without arguments.

if type(OnPickGreatItem) == "function" and OnPickGreatItem ~= _bw_on_pick_great_item_wrapper then
    local orig_on_pick_great_item = OnPickGreatItem
    _bw_on_pick_great_item_wrapper = function(name, origin)
        local is_player = (type(A_GetPropertyB) == "function") and (A_GetPropertyB(name, "IsPlayer") == true)
        if is_player then
            return orig_on_pick_great_item(name, origin)
        end
        if type(PlayInfodiskBotEffect) == "function" then
            return PlayInfodiskBotEffect(name, origin)
        end
    end
    OnPickGreatItem = _bw_on_pick_great_item_wrapper
end
