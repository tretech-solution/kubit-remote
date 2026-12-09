import 'package:flutter/material.dart';
import 'package:flutter_hbb/common.dart';
import 'package:flutter_hbb/common/widgets/login.dart';
import 'package:flutter_hbb/consts.dart';
import 'package:get/get.dart';
import 'package:url_launcher/url_launcher_string.dart';

/// KuBIT: who is signed in, always in sight (PO 2026-12-09, like TeamViewer's
/// account button). Initials with a green dot when signed in; the menu shows
/// the name, e-mail, company and role, the groups a limited person sees,
/// "Edit account…" (the panel) and "Sign out". Signed out: "Sign in".
class KubitAccountButton extends StatelessWidget {
  const KubitAccountButton({Key? key}) : super(key: key);

  static const _online = Color(0xFF22C55E);

  @override
  Widget build(BuildContext context) {
    return Obx(() {
      final user = gFFI.userModel;
      if (!user.isLogin) {
        return Padding(
          padding: const EdgeInsets.symmetric(horizontal: 4),
          child: TextButton.icon(
            style: TextButton.styleFrom(
                padding: const EdgeInsets.symmetric(horizontal: 8),
                minimumSize: const Size(0, 26)),
            onPressed: () => loginDialog(),
            icon: const Icon(Icons.person_outline, size: 16),
            label: const Text('Sign in'),
          ),
        );
      }
      final name = user.displayNameOrUserName;
      return Tooltip(
        message: user.userName.value,
        child: PopupMenuButton<String>(
          tooltip: '',
          offset: const Offset(0, 32),
          onSelected: (value) {
            if (value == 'edit') {
              launchUrlString(kKubitPanelUrl);
            } else if (value == 'signout') {
              logOutConfirmDialog();
            }
          },
          itemBuilder: (context) => [
            PopupMenuItem<String>(
              enabled: false,
              child: _AccountHeader(name: name),
            ),
            const PopupMenuDivider(),
            PopupMenuItem<String>(
              value: 'edit',
              child: const Text('Edit account…'),
            ),
            PopupMenuItem<String>(
              value: 'signout',
              child: const Text('Sign out'),
            ),
          ],
          child: Padding(
            padding: const EdgeInsets.symmetric(horizontal: 6),
            child: Stack(
              clipBehavior: Clip.none,
              children: [
                CircleAvatar(
                  radius: 12,
                  backgroundColor: MyTheme.accent,
                  child: Text(_initials(name),
                      style: const TextStyle(
                          color: Colors.white,
                          fontSize: 10,
                          fontWeight: FontWeight.w600)),
                ),
                Positioned(
                  right: -1,
                  bottom: -1,
                  child: Container(
                    width: 9,
                    height: 9,
                    decoration: BoxDecoration(
                      color: _online,
                      shape: BoxShape.circle,
                      border: Border.all(
                          color: Theme.of(context).scaffoldBackgroundColor,
                          width: 1.5),
                    ),
                  ),
                ),
              ],
            ),
          ),
        ),
      );
    });
  }

  static String _initials(String name) {
    final source = name.contains('@') ? name.split('@').first : name;
    final parts = source
        .split(RegExp(r'[\s._-]+'))
        .where((p) => p.isNotEmpty)
        .toList();
    if (parts.isEmpty) return '?';
    final first = parts.first.characters.first;
    final second = parts.length > 1 ? parts[1].characters.first : '';
    return (first + second).toUpperCase();
  }
}

class _AccountHeader extends StatelessWidget {
  final String name;
  const _AccountHeader({required this.name});

  static String roleLabel(String role) {
    switch (role) {
      case 'staff':
        return 'KuBIT staff';
      case 'admin':
        return 'Administrator';
      case 'user':
        return 'User';
      default:
        return '';
    }
  }

  @override
  Widget build(BuildContext context) {
    final user = gFFI.userModel;
    final textColor = Theme.of(context).textTheme.bodyMedium?.color;
    final muted = textColor?.withOpacity(0.65);
    final email = user.email.value.isNotEmpty
        ? user.email.value
        : user.userName.value;
    final role = roleLabel(user.role.value);
    final company = user.company.value;
    final groups = user.limitedGroups;
    return ConstrainedBox(
      constraints: const BoxConstraints(minWidth: 220, maxWidth: 300),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        mainAxisSize: MainAxisSize.min,
        children: [
          Text(name,
              style: TextStyle(
                  color: textColor, fontSize: 15, fontWeight: FontWeight.w600)),
          Row(children: [
            Container(
              width: 8,
              height: 8,
              margin: const EdgeInsets.only(right: 6),
              decoration: const BoxDecoration(
                  color: KubitAccountButton._online, shape: BoxShape.circle),
            ),
            Text('Online',
                style: TextStyle(color: muted, fontSize: 12)),
          ]).marginOnly(top: 2),
          if (email != name)
            Text(email, style: TextStyle(color: muted, fontSize: 12))
                .marginOnly(top: 6),
          if (company.isNotEmpty || role.isNotEmpty)
            Text(
              [company, role].where((s) => s.isNotEmpty).join(' · '),
              style: TextStyle(color: textColor, fontSize: 12),
            ).marginOnly(top: 6),
          if (groups.isNotEmpty)
            Text('Sees only: ${groups.join(', ')}',
                    style: TextStyle(color: muted, fontSize: 12))
                .marginOnly(top: 4),
        ],
      ),
    );
  }
}
