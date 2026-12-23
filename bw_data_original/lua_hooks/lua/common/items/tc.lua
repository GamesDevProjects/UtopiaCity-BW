-- Clean-room Tier 2 post-load hook for lua/common/Items/TC.lua (REQ-9).
-- Replaces TC_Animate so each teleport overlay stage owns its own callback
-- table instead of aliasing the outer Obj table and abandoning lowercase obj.

if type(TC_Animate) == "function" and TC_Animate ~= _bw_tc_animate then
    _bw_tc_animate = function()
        local phase1 = {}
        function phase1:OnRemove()
            if type(TC) == "table" and TC.Teleport_Base then
                console_cmd("translate 208 6.5 -358 311.962 2.05998")
            else
                console_cmd("game teleport")
            end

            local phase2 = {}
            function phase2:OnRemove()
                local phase3 = {}
                function phase3:OnRemove()
                    Game_SetVar("TC_InUse", false)
                end

                Map_OverLay:SetScreen("teleport_face3", 500, phase3)
                if type(TC) == "table" then
                    Map_Fov:SetFov(TC.Fov_2)
                end
                SetTimer("End", "Deactivate_TC", 500, false, 0)
            end

            Map_OverLay:SetScreen("teleport_face", 500, phase2)
        end

        Map_OverLay:SetScreen("teleport_face2", 500, phase1)
    end
    TC_Animate = _bw_tc_animate
end
