// The public UI buffer owns exactly this entire non-executable section.
__attribute__((used, section("__DATA,__ui_title"))) char displayedTitle[128] = "Menu";
const char *menu_title(void) { return displayedTitle; }
unsigned plus_seven(unsigned input) { return input + 7; }
