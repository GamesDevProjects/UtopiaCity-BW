-- Clean-room Tier 2 post-load hook for lua/MasterMind.lua (VF-15, REQ-9).
-- Initializes DeadBotCount safely, makes D1Die..D4Die idempotent, guards ChipDie
-- nil/bool states in BotRespawner, and provides an anti-softlock emergency energy
-- rescue only when the player is alive, ChipDie is false, current weapon HUD ammo
-- counters (player/bullets + player/bulletsInCharger) are 0, energy is critically
-- low (< 25), and the >= 10s cooldown has elapsed.

if type(include) == "function" then
    include("player")
    include("gui")
end

local BW_MM_LOW_ENERGY_THRESHOLD = 25
local BW_MM_RESCUE_ENERGY_CAP = 60
local BW_MM_RESCUE_COOLDOWN_MS = 10000
local BW_MM_FLOOR_INTERVAL_MS = 4000
local BW_MM_FLOOR_TIMER = "BW_MM_AmmoFloor"
local BW_MM_COOLDOWN_TIMER = "BW_MM_RescueCooldown"

local bw_rescue_on_cooldown = false

DeadBotCount = DeadBotCount or 0
if ChipDie == nil then
    ChipDie = false
end
D1Dead = D1Dead or false
D2Dead = D2Dead or false
D3Dead = D3Dead or false
D4Dead = D4Dead or false

local function bw_is_chip_dead()
    return ChipDie == true
end

local function bw_stop_rescue_timers()
    if type(KillTimer) == "function" then
        KillTimer(BW_MM_FLOOR_TIMER)
        KillTimer(BW_MM_COOLDOWN_TIMER)
    end
    bw_rescue_on_cooldown = false
end

function BW_MasterMind_ClearRescueCooldown()
    bw_rescue_on_cooldown = false
end

local function bw_is_current_weapon_empty()
    if type(GUI_GetIntChunk) ~= "function" then
        return false
    end

    local bullets = tonumber(GUI_GetIntChunk("player/bullets"))
    local charger = tonumber(GUI_GetIntChunk("player/bulletsInCharger"))
    if bullets == nil or charger == nil then
        return false
    end

    return (bullets + charger) <= 0
end

local function bw_enforce_survival_floor()
    if bw_is_chip_dead() then
        bw_stop_rescue_timers()
        return
    end

    if bw_rescue_on_cooldown then
        return
    end

    if type(Player_IsDead) == "function" and Player_IsDead() then
        return
    end

    if type(A_GetPropertyD) ~= "function" or type(A_SetPropertyD) ~= "function" then
        return
    end

    local health = A_GetPropertyD("#", "Health")
    if type(health) == "number" and health <= 0 then
        return
    end

    if not bw_is_current_weapon_empty() then
        return
    end

    local energy = A_GetPropertyD("#", "EnergyAmount")
    if type(energy) ~= "number" or energy >= BW_MM_LOW_ENERGY_THRESHOLD then
        return
    end

    A_SetPropertyD("#", "EnergyAmount", BW_MM_RESCUE_ENERGY_CAP)
    bw_rescue_on_cooldown = true
    if type(SetTimer) == "function" then
        SetTimer(BW_MM_COOLDOWN_TIMER, "BW_MasterMind_ClearRescueCooldown", BW_MM_RESCUE_COOLDOWN_MS, false, 0)
    end
end

function BW_MasterMind_AmmoFloorTick()
    if bw_is_chip_dead() then
        bw_stop_rescue_timers()
        return
    end

    bw_enforce_survival_floor()

    if type(SetTimer) == "function" then
        SetTimer(BW_MM_FLOOR_TIMER, "BW_MasterMind_AmmoFloorTick", BW_MM_FLOOR_INTERVAL_MS, false, 0)
    end
end

local function bw_after_destructor_die()
    bw_enforce_survival_floor()
    if (not bw_is_chip_dead()) and type(SetTimer) == "function" then
        SetTimer("RespawnDelay", "BotRespawner", 5000, false, 0)
    end
end

function D1Die()
    DeadBotCount = tonumber(DeadBotCount) or 0
    if not D1Dead then
        D1Dead = true
        DeadBotCount = DeadBotCount + 1
    end
    bw_after_destructor_die()
end

function D2Die()
    DeadBotCount = tonumber(DeadBotCount) or 0
    if not D2Dead then
        D2Dead = true
        DeadBotCount = DeadBotCount + 1
    end
    bw_after_destructor_die()
end

function D3Die()
    DeadBotCount = tonumber(DeadBotCount) or 0
    if not D3Dead then
        D3Dead = true
        DeadBotCount = DeadBotCount + 1
    end
    bw_after_destructor_die()
end

function D4Die()
    DeadBotCount = tonumber(DeadBotCount) or 0
    if not D4Dead then
        D4Dead = true
        DeadBotCount = DeadBotCount + 1
    end
    bw_after_destructor_die()
end

function BotRespawner()
    DeadBotCount = tonumber(DeadBotCount) or 0

    if bw_is_chip_dead() then
        if type(KillTimer) == "function" then
            KillTimer("RespawnDelay")
        end
        bw_stop_rescue_timers()
        return
    end

    bw_enforce_survival_floor()

    if DeadBotCount >= 3 then
        if D1Dead then
            A_SendMessage("Mastermind/Block_MM/D_1", "cmd_respawn")
            D1Dead = false
        end
        if D2Dead then
            A_SendMessage("Mastermind/Block_MM/D_2", "cmd_respawn")
            D2Dead = false
        end
        if D3Dead then
            A_SendMessage("Mastermind/Block_MM/D_3", "cmd_respawn")
            D3Dead = false
        end
        if D4Dead then
            A_SendMessage("Mastermind/Block_MM/D_4", "cmd_respawn")
            D4Dead = false
        end
        DeadBotCount = 0
    end
end

if (not bw_is_chip_dead()) and type(SetTimer) == "function" then
    SetTimer(BW_MM_FLOOR_TIMER, "BW_MasterMind_AmmoFloorTick", BW_MM_FLOOR_INTERVAL_MS, false, 0)
end
