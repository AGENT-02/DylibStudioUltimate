#import <UIKit/UIKit.h>
extern const char *hidden_title(void);
extern char *make_label(char *);
void show_panel(UILabel *label, UIButton *button) {
    char buffer[64];
    label.text=[NSString stringWithUTF8String:make_label(buffer)];
    [button setTitle:@"Edit choices" forState:UIControlStateNormal];
}
NSString *control_title(void) {
    return [NSString stringWithUTF8String:hidden_title()];
}
