-- Clean-room Tier 2 post-load hook for Lua/common/Items/Camera.lua (VF-23).
-- Signals briefing camera activation/deactivation to UtopiaCityBW.dll via
-- BW_SetCameraBriefingActive(bool) without copying retail code or modifying
-- Protection Shield / a_buddha state.

if type(BW_SetCameraBriefingActive) == "function" then
    BW_SetCameraBriefingActive(false)
end

if type(Camera) == "table" and not Camera._bw_briefing_hooked then
    Camera._bw_briefing_hooked = true

    local orig_activate = Camera.Activate
    if type(orig_activate) == "function" then
        function Camera:Activate(...)
            local results = { orig_activate(self, unpack(arg)) }
            if type(BW_SetCameraBriefingActive) == "function" then
                BW_SetCameraBriefingActive(true)
            end
            return unpack(results)
        end
    end

    local orig_deactivate = Camera.Deactivate
    if type(orig_deactivate) == "function" then
        function Camera:Deactivate(...)
            if type(BW_SetCameraBriefingActive) == "function" then
                BW_SetCameraBriefingActive(false)
            end
            return orig_deactivate(self, unpack(arg))
        end
    end
end
