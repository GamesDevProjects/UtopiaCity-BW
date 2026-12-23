-- Clean-room Tier 2 post-load hook for lua/common/Service/Manage_Effects.lua (REQ-9).
-- Replaces Map_Manage:ToggleInUse so numeric item indices resolve cleanly
-- without an inner local shadowing the resolved item index.

if type(Map_Manage) == "table" and not Map_Manage._bw_toggle_hooked then
    Map_Manage._bw_toggle_hooked = true

    function Map_Manage:ToggleInUse(item_key)
        if type(self.Items) ~= "table" or type(self.State) ~= "table" then
            return false
        end

        local item_index = nil
        local count = self.size or 0

        if type(item_key) == "string" then
            for idx = 1, count do
                local entry = self.Items[idx]
                if entry and entry.name == item_key then
                    item_index = idx
                    break
                end
            end
            if item_index == nil then
                return false
            end
        elseif type(item_key) == "number" then
            if item_key < 1 or item_key > count or self.Items[item_key] == nil then
                return false
            end
            item_index = item_key
        else
            return false
        end

        if self.State[item_index] then
            self:DeactivateItem(item_index)
            return true
        end

        local compat_row = self.Compatibility[item_index]
        if type(compat_row) == "table" then
            for idx = 1, count do
                if compat_row[idx] == self.Denied and self.State[idx] then
                    return false
                end
            end
            for idx = 1, count do
                if compat_row[idx] == self.Main and self.State[idx] then
                    self:DeactivateItem(idx)
                end
            end
        end

        self:ActivateItem(item_index)
        return true
    end
end
