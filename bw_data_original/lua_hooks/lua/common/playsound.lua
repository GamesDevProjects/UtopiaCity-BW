-- Clean-room Tier 2 post-load hook for lua/common/PlaySound.lua (VF-35).
-- Ensures Map_Sound:SetSound passes self.SceneID (capital S) instead of nil
-- self.sceneID into Sound:SetSceneID.

if type(Map_Sound) == "table" and type(Map_Sound.SetSound) == "function" and not Map_Sound._bw_sceneid_hooked then
    Map_Sound._bw_sceneid_hooked = true
    local orig_set_sound = Map_Sound.SetSound
    function Map_Sound:SetSound(...)
        local prev_lower_scene_id = self.sceneID
        self.sceneID = self.SceneID
        local results = { orig_set_sound(self, unpack(arg)) }
        self.sceneID = prev_lower_scene_id
        return unpack(results)
    end
end
