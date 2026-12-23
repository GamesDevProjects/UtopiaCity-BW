-- Clean-room Tier 2 post-load hook for lua/common/Items/TimeFreeze.lua (VF-26).
-- Fixes the misplaced Displace parameter between TimeFreeze:Activate() and
-- TimeFreeze:Deactivate(displace) so displaced deactivation triggers gui_use
-- identically to Protect.lua.

if type(TimeFreeze) == "table" and not TimeFreeze._bw_displace_hooked then
    TimeFreeze._bw_displace_hooked = true

    local orig_activate = TimeFreeze.Activate
    if type(orig_activate) == "function" then
        function TimeFreeze:Activate()
            return orig_activate(self)
        end
    end

    local orig_deactivate = TimeFreeze.Deactivate
    if type(orig_deactivate) == "function" then
        function TimeFreeze:Deactivate(displace)
            local prev_global_displace = Displace
            Displace = nil
            local results = { orig_deactivate(self) }
            Displace = prev_global_displace
            if displace and type(console_cmd) == "function" then
                console_cmd("gui_use")
            end
            return unpack(results)
        end
    end
end
