const std = @import("std");

test "loader mutation module tests" {
    _ = @import("loader_meta");
    _ = @import("loader_mutate");
    try std.testing.expect(true);
}
