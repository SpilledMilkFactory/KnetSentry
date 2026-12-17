// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once
namespace ks::workspace {
// Presentation only: no acquisition, evidence, filters or authorization state.
enum class Profile { dashboard, investigation, wallboard };
struct Layout {
    Profile profile{Profile::dashboard};
    bool overview{true}, details{true};
    int result_share{60};
    bool operator==(const Layout&) const = default;
};
constexpr Profile profile(int n) {
    return n==1?Profile::investigation:n==2?Profile::wallboard:Profile::dashboard;
}
constexpr int share(int n) {return n>=25&&n<=75?n:60;}
constexpr Layout preset(Profile p) {
    switch(p){
    case Profile::investigation:return {p,false,true,60};
    case Profile::wallboard:return {p,true,false,60};
    default:return {};
    }
}
}
