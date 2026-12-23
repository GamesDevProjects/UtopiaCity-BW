-- Clean-room Tier 2 post-load hook for lua/common/UsePostProcess.lua (REQ-9).
-- Defines the missing Call_Release_PP timer callback by delegating to Call_Kill_PP.

function Call_Release_PP(...)
    if type(Call_Kill_PP) == "function" then
        if type(Map_PP) ~= "table" or Map_PP.CurrentEffect ~= nil then
            return Call_Kill_PP(unpack(arg))
        end
    end
end
