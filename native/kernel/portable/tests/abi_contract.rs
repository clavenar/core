// Released native call numbers are shared by the independent RV64 and AMD64 ELFs.
macro_rules! syscall_numbers {
    ($($name:ident = $expected:literal),+ $(,)?) => {
        #[test]
        fn native_call_numbers_stay_stable() {
            $(assert_eq!(clv_abi::$name, $expected, stringify!($name));)+
        }
    };
}

syscall_numbers! {
    SYS_PROBE = 0,
    SYS_EXIT = 1,
    SYS_WRITE_CONSOLE = 2,
    SYS_TIMER_FIRED = 3,
    SYS_READ_CONSOLE = 4,
    SYS_OPEN = 5,
    SYS_READ = 6,
    SYS_READDIR = 7,
    SYS_CLOSE = 8,
    SYS_WRITE = 9,
    SYS_UNLINK = 10,
    SYS_MKDIR = 11,
    SYS_CHDIR = 12,
    SYS_GETCWD = 13,
    SYS_RMDIR = 14,
    SYS_SPAWN = 15,
    SYS_WAIT = 16,
    SYS_OPEN_AT = 17,
    SYS_SPAWN_AT = 18,
    SYS_MESSAGE_SEND = 19,
    SYS_MESSAGE_RECV = 20,
    SYS_SPAWN_WITH_MESSAGE = 21,
    SYS_SPAWN_AT_WITH_MESSAGE = 22,
    SYS_SPAWN_WITH_FILE = 23,
    SYS_SPAWN_REQUEST = 24,
    SYS_REQUEST_RECV = 25,
    SYS_REPLY_SEND = 26,
    SYS_REPLY_RECV = 27,
    SYS_SPAWN_WITH_FILE_PIPE = 28,
    SYS_PIPE_READ = 29,
    SYS_PIPE_WRITE = 30,
    SYS_PIPE_CLOSE = 31,
    SYS_EVENT_WAIT = 32,
    SYS_GOAL_CREATE = 33,
    SYS_GOAL_RUN = 34,
    SYS_GOAL_STATUS = 35,
    SYS_GOAL_CLOSE = 36,
    SYS_GOAL_CANCEL = 37,
    SYS_AGENT_RUN = 38,
    SYS_AGENT_STATUS = 39,
    SYS_AGENT_SUSPEND = 40,
    SYS_AGENT_RESUME = 41,
    SYS_AGENT_RUN_SUSPENDED = 42,
    SYS_GOAL_BUDGET = 43,
    SYS_GOAL_RUN_WITH_REPLY_BUDGET = 44,
    SYS_AGENT_RUN_WITH_REPLY_BUDGET = 45,
    SYS_GOAL_GRANT_FILE = 46,
    SYS_AGENT_DELEGATE = 47,
    SYS_GOAL_GRANT_DELEGABLE_FILE = 48,
    SYS_AGENT_DELEGATE_WITH_FILE = 49,
    SYS_GOAL_AUDIT = 50,
    SYS_GOAL_REPLY_AUDIT = 51,
}
