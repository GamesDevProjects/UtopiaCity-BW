-- Clean-room Tier 2 post-load hook for lua/common/Service/HookOnGameEvent.lua (REQ-9).
-- Restores EN->RU parity in RestoreEffectsDefault by always resetting player
-- and weapon skins on save load.

if type(RestoreEffectsDefault) == "function" and RestoreEffectsDefault ~= _bw_restore_effects_default_wrapper then
    local orig_restore_effects_default = RestoreEffectsDefault
    _bw_restore_effects_default_wrapper = function(...)
        local results = { orig_restore_effects_default(unpack(arg)) }
        if type(A_SetPropertyS) == "function" then
            A_SetPropertyS("#", "Skin", "s")
            A_SetPropertyS("#", "WeaponSkin", "default")
        end
        return unpack(results)
    end
    RestoreEffectsDefault = _bw_restore_effects_default_wrapper
end
