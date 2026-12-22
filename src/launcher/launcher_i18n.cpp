#include "launcher/launcher_i18n.h"

namespace bw {

namespace {

constexpr UiStrings kStringsEn = {
    // Window / Brand
    "Utopia City: Basov Works",
    "UTOPIA CITY",
    "Basov Works",

    // Screen 1: Main Hub
    "Basov Works",
    "PLAY",
    "BW EDITION",
    "BW ORIGINAL",
    "Settings",
    "Exit",

    // Main Hub contextual hints
    "About the project and author",
    "Full edition with stability fixes and improvements",
    "Original 2005 gameplay with compatibility fixes only",
    "Display, frame rate, field of view, audio, and controls",
    "Close the launcher",

    // Control bar prompts
    "Select",
    "Navigate",
    "Exit",
    "Back",
    "Tab",
    "Change",
    "Reset",
    "Open",
    "Refresh",
    "News",

    // Screen 2: About
    "Utopia City: Basov Works",
    "Steam EN \xC2\xB7 2006",
    "Steam RU \xC2\xB7 2005",
    "Installed Copy",
    "Created by Alexander Basov's workshop (Basov Works). Runs cleanly on top of your installed game copy without recompiling or modifying original files on disk.",
    "BW Edition includes the full set of stability fixes, modern widescreen support, and future enhancements. BW Original preserves the 2005 gameplay with compatibility fixes for Windows 10 and 11.",
    "Requires a legally owned copy of Utopia City",

    // Screen 3: Settings
    "Settings",
    "Changes are saved automatically",
    "Settings reset to defaults",

    "Display",
    "Audio",
    "Controls",
    "Game",

    // Settings rows & descriptions
    "Display Mode",
    "Borderless lets you switch windows instantly without screen flicker.",
    "Resolution",
    "Image sharpness and screen proportions. Native monitor resolution is recommended.",
    "Monitor",
    "Choose which display the game opens on.",
    "FPS Limit",
    "Smooth frame rate while keeping in-game physics stable.",
    "VSync",
    "Eliminates horizontal screen tearing when turning the camera.",
    "Auto Widescreen FOV",
    "Automatically expands field of view on widescreen displays without distortion.",
    "Base Field of View",
    "Reference 4:3 field of view angle. The effective widescreen angle updates live.",

    "Audio Mode",
    "Choose whether game audio mutes when switching to another window.",
    "Effects Volume",
    "Adjusts in-game sound effects volume.",
    "Music Volume",
    "Adjusts background music volume.",

    "Mouse Sensitivity",
    "Controls camera turn speed when moving the mouse.",
    "Invert Vertical Look",
    "Reverses vertical mouse look direction.",

    "Intro Videos",
    "Skip startup videos to go straight to the main menu.",
    "Pause When Unfocused",
    "Automatically pauses gameplay when you switch to another window.",

    // Option value labels
    "Borderless",
    "Windowed",
    "Fullscreen",
    "Auto",
    "On",
    "Off",
    "Mute in Background",
    "Muted",
    "Always On",
    "Skip",
    "Play",
    "Display",
    "Primary",

    // Screen 4: News & Releases
    "NEWS",
    "News & Releases",
    "RECENT NEWS (LAST 30 DAYS)",
    "ALL BASOV WORKS RELEASES",
    "Refreshing feed...",
    "No recent items available"
};

constexpr UiStrings kStringsRu = {
    // Window / Brand
    "Utopia City: Basov Works",
    "UTOPIA CITY",
    "Basov Works",

    // Screen 1: Main Hub
    "Basov Works",
    "ИГРАТЬ",
    "BW EDITION",
    "BW ORIGINAL",
    "Настройки",
    "Выход",

    // Main Hub contextual hints
    "Информация о проекте и авторе",
    "Полная версия с исправлениями и улучшениями",
    "Оригинальная игра с базовыми фиксами совместимости",
    "Экран, частота кадров, обзор, звук и управление",
    "Закрыть лаунчер",

    // Control bar prompts
    "Выбрать",
    "Навигация",
    "Выход",
    "Назад",
    "Вкладка",
    "Изменить",
    "Сбросить",
    "Открыть",
    "Обновить",
    "Новости",

    // Screen 2: About
    "Utopia City: Basov Works",
    "Steam EN \xC2\xB7 2006",
    "Steam RU \xC2\xB7 2005",
    "Установленная копия",
    "Надстройка от мастерской Александра Басова (Basov Works), которая работает поверх установленной копии игры без пересборки и без изменения исходных файлов на диске.",
    "BW Edition включает полный набор исправлений стабильности, современную поддержку широких экранов и улучшения удобства. BW Original запускает оригинальную игру только с базовыми фиксами совместимости для Windows 10 и 11.",
    "Требуется установленная лицензионная копия игры",

    // Screen 3: Settings
    "Настройки",
    "Параметры сохраняются автоматически",
    "Настройки сброшены по умолчанию",

    "Экран",
    "Звук",
    "Управление",
    "Игра",

    // Settings rows & descriptions
    "Режим экрана",
    "Без рамки позволяет мгновенно сворачивать игру без мигания экрана.",
    "Разрешение",
    "Четкость изображения и пропорции экрана. Рекомендуется родное разрешение монитора.",
    "Монитор",
    "Выберите монитор, на котором будет запускаться игра.",
    "Лимит FPS",
    "Плавная частота кадров с корректной работой игровой физики.",
    "VSync",
    "Убирает горизонтальные разрывы изображения при повороте камеры.",
    "Автообзор под широкий экран",
    "Автоматически расширяет обзор под широкий экран без искажений.",
    "Базовый угол обзора",
    "Исходный угол обзора для 4:3. Итоговый угол для вашего экрана рассчитывается автоматически.",

    "Режим звука",
    "Выберите, должен ли звук стихать при переключении на другое окно.",
    "Громкость эффектов",
    "Регулирует громкость игровых звуковых эффектов.",
    "Громкость музыки",
    "Регулирует громкость фоновой музыки.",

    "Чувствительность мыши",
    "Регулирует скорость поворота камеры мышью.",
    "Инверсия оси Y",
    "Меняет направление вертикального обзора мышью на противоположное.",

    "Вступительные ролики",
    "Пропустить заставки при запуске, чтобы сразу попасть в главное меню.",
    "Пауза в фоне",
    "Автоматически ставит игру на паузу при переключении на другое окно.",

    // Option value labels
    "Без рамки",
    "В окне",
    "Полный экран",
    "Авто",
    "Вкл",
    "Выкл",
    "Тихо в фоне",
    "Без звука",
    "Всегда вкл",
    "Пропускать",
    "Показывать",
    "Монитор",
    "Основной",

    // Screen 4: News & Releases
    "НОВОСТИ",
    "Новости и релизы",
    "НОВОСТИ ЗА ПОСЛЕДНИЙ МЕСЯЦ",
    "ВСЕ РЕЛИЗЫ BASOV WORKS",
    "Обновление ленты...",
    "Нет доступных публикаций"
};

} // namespace

UiLanguage DetectUiLanguage(GameEdition edition) noexcept {
    if (edition == GameEdition::SteamRu2005) {
        return UiLanguage::Ru;
    }
    return UiLanguage::En;
}

UiLanguage DetectUiLanguageForBinDir(const std::filesystem::path& bin_dir) {
    return DetectUiLanguage(DetectGameEdition(bin_dir));
}

std::string_view ToIsoCode(UiLanguage lang) noexcept {
    switch (lang) {
        case UiLanguage::Ru: return "ru";
        case UiLanguage::En: return "en";
    }
    return "en";
}

const UiStrings& GetUiStrings(UiLanguage lang) noexcept {
    switch (lang) {
        case UiLanguage::Ru: return kStringsRu;
        case UiLanguage::En: return kStringsEn;
    }
    return kStringsEn;
}

std::string_view GetEditionBadgeLabel(GameEdition edition, const UiStrings& strings) noexcept {
    switch (edition) {
        case GameEdition::SteamEn2006: return strings.about_edition_en;
        case GameEdition::SteamRu2005: return strings.about_edition_ru;
        case GameEdition::Unknown:     return strings.about_edition_unknown;
    }
    return strings.about_edition_unknown;
}

std::vector<std::string_view> CollectAllUiStrings(const UiStrings& s) {
    std::vector<std::string_view> out = {
        s.window_title,
        s.hero_title,
        s.brand_name,
        s.hub_about,
        s.hub_play,
        s.hub_badge_edition,
        s.hub_badge_original,
        s.hub_settings,
        s.hub_exit,
        s.hint_about,
        s.hint_edition,
        s.hint_original,
        s.hint_settings,
        s.hint_exit,
        s.prompt_select,
        s.prompt_navigate,
        s.prompt_exit,
        s.prompt_back,
        s.prompt_tab,
        s.prompt_change,
        s.prompt_reset,
        s.prompt_open,
        s.prompt_refresh,
        s.prompt_news,
        s.about_title,
        s.about_edition_en,
        s.about_edition_ru,
        s.about_edition_unknown,
        s.about_copy_1,
        s.about_copy_2,
        s.about_footer_hint,
        s.settings_title,
        s.settings_autosave_hint,
        s.settings_reset_toast,
        s.tab_display,
        s.tab_audio,
        s.tab_controls,
        s.tab_game,
        s.row_display_mode,
        s.desc_display_mode,
        s.row_resolution,
        s.desc_resolution,
        s.row_monitor,
        s.desc_monitor,
        s.row_fps_limit,
        s.desc_fps_limit,
        s.row_vsync,
        s.desc_vsync,
        s.row_auto_fov,
        s.desc_auto_fov,
        s.row_base_fov,
        s.desc_base_fov,
        s.row_audio_mode,
        s.desc_audio_mode,
        s.row_sfx_volume,
        s.desc_sfx_volume,
        s.row_music_volume,
        s.desc_music_volume,
        s.row_mouse_sens,
        s.desc_mouse_sens,
        s.row_invert_y,
        s.desc_invert_y,
        s.row_skip_intro,
        s.desc_skip_intro,
        s.row_pause_unfocused,
        s.desc_pause_unfocused,
        s.val_borderless,
        s.val_windowed,
        s.val_fullscreen,
        s.val_auto,
        s.val_on,
        s.val_off,
        s.val_audio_bg_mute,
        s.val_audio_muted,
        s.val_audio_always_on,
        s.val_intro_skip,
        s.val_intro_play,
        s.val_monitor_prefix,
        s.val_primary_tag,
        s.news_card_eyebrow,
        s.news_title,
        s.news_section_recent,
        s.news_section_releases,
        s.news_refreshing,
        s.news_empty_hint
    };

    for (const auto& link : kCanonicalAboutLinks) {
        out.push_back(link.label);
        out.push_back(link.url);
    }
    return out;
}

bool ContainsEmDash(std::string_view utf8) noexcept {
    for (size_t i = 0; i + 2 < utf8.size(); ++i) {
        if (static_cast<unsigned char>(utf8[i]) == 0xE2 &&
            static_cast<unsigned char>(utf8[i + 1]) == 0x80 &&
            static_cast<unsigned char>(utf8[i + 2]) == 0x94) {
            return true;
        }
    }
    return false;
}

std::string SanitizeDisplayText(std::string_view utf8) {
    std::string out;
    out.reserve(utf8.size());
    for (size_t i = 0; i < utf8.size(); ++i) {
        const unsigned char b = static_cast<unsigned char>(utf8[i]);
        // Replace UTF-8 em dash (U+2014: E2 80 94) and en dash (U+2013: E2 80 93) with ASCII '-'.
        if (b == 0xE2 && i + 2 < utf8.size() &&
            static_cast<unsigned char>(utf8[i + 1]) == 0x80 &&
            (static_cast<unsigned char>(utf8[i + 2]) == 0x94 ||
             static_cast<unsigned char>(utf8[i + 2]) == 0x93)) {
            out.push_back('-');
            i += 2;
            continue;
        }
        if (b == '\r' || b == '\n' || b == '\t') {
            out.push_back(' ');
            continue;
        }
        if (b < 0x20 || b == 0x7F) {
            continue;
        }
        out.push_back(static_cast<char>(b));
    }

    size_t start = 0;
    while (start < out.size() && out[start] == ' ') {
        ++start;
    }
    size_t end = out.size();
    while (end > start && out[end - 1] == ' ') {
        --end;
    }
    return out.substr(start, end - start);
}

} // namespace bw
