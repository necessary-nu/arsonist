use super::*;

// [spec:ars:req:mesh.membership/test]
#[test]
fn both_sides_keep_the_same_connection() {
    // A restart of the peer always wins: its old connection is gone.
    assert!(replaces((1, true), (2, true), true));
    assert!(replaces((1, false), (2, true), false));
    // The side that opened the old one gave it up and opened another.
    assert!(replaces((1, true), (1, true), false));
    assert!(replaces((1, false), (1, false), true));
    // Both opened one at once: the lower EndpointId's wins on both sides.
    for ours_win in [true, false] {
        let here_old_ours = replaces((1, true), (1, false), ours_win);
        let here_old_theirs = replaces((1, false), (1, true), ours_win);
        // The other host sees the same two connections with sides swapped
        // and the opposite verdict on who wins.
        let there_old_theirs = replaces((1, false), (1, true), !ours_win);
        let there_old_ours = replaces((1, true), (1, false), !ours_win);
        // Whichever arrived first, each side ends with the winner's.
        assert_eq!(here_old_ours, !ours_win);
        assert_eq!(here_old_theirs, ours_win);
        assert_eq!(there_old_theirs, !ours_win);
        assert_eq!(there_old_ours, ours_win);
    }
}
