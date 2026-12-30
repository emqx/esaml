%% esaml - SAML for erlang
%%
%% Copyright (c) 2013, Alex Wilson and the University of Queensland
%% All rights reserved.
%%
%% Distributed subject to the terms of the 2-clause BSD license, see
%% the LICENSE file in the root of the distribution.

-module(esaml_binding_tests).

-include_lib("eunit/include/eunit.hrl").
-include_lib("xmerl/include/xmerl.hrl").

-define(deflate, <<"urn:oasis:names:tc:SAML:2.0:bindings:URL-Encoding:DEFLATE">>).

decode_response_rejects_external_entity_test() ->
    File = secret_file(),
    ok = file:write_file(File, <<"sensitive">>),
    try
        SAMLResponse = base64:encode(malicious_response(File)),
        assert_doctype_not_allowed(catch esaml_binding:decode_response(<<"post">>, SAMLResponse))
    after
        file:delete(File)
    end.

decode_response_rejects_deflated_external_entity_test() ->
    File = secret_file(),
    ok = file:write_file(File, <<"sensitive">>),
    try
        SAMLResponse = base64:encode(zlib:zip(malicious_response(File))),
        assert_doctype_not_allowed(catch esaml_binding:decode_response(?deflate, SAMLResponse))
    after
        file:delete(File)
    end.

decode_response_rejects_internal_entity_test() ->
    SAMLResponse = base64:encode(internal_entity_response()),
    assert_doctype_not_allowed(catch esaml_binding:decode_response(<<"post">>, SAMLResponse)).

decode_response_allows_predefined_entity_test() ->
    SAMLResponse = base64:encode(<<"<Response>Tom &amp; Jerry</Response>">>),
    #xmlElement{content = [#xmlText{value = "Tom & Jerry"}]} =
        esaml_binding:decode_response(<<"post">>, SAMLResponse).

decode_response_size_limit_test() ->
    Xml = fun(Size) -> iolist_to_binary(["<a>", binary:copy(<<"x">>, Size - 7), "</a>"]) end,
    Max = 1024 * 1024,
    [begin
        ?assertMatch(#xmlElement{name = "a"}, esaml_binding:decode_response(Encoding, base64:encode(Pack(Xml(Max))))),
        ?assertError(message_too_large, esaml_binding:decode_response(Encoding, base64:encode(Pack(Xml(Max + 1)))))
     end || {Encoding, Pack} <- [
        {?deflate, fun zlib:zip/1},
        {<<"post">>, fun zlib:zip/1},
        {<<"post">>, fun(X) -> X end}
    ]].

decode_response_rejects_bad_deflate_test() ->
    Zipped = zlib:zip(<<"<Response>text</Response>">>),
    [?assertError(_, esaml_binding:decode_response(?deflate, base64:encode(Data)))
     || Data <- [<<>>, <<"not deflate">>, binary:part(Zipped, 0, byte_size(Zipped) - 4)]].

assert_doctype_not_allowed(Result) ->
    ?assertMatch(
        {'EXIT', {{invalid_xml, doctype_not_allowed}, _}},
        Result
    ).

secret_file() ->
    filename:join([
        os:getenv("TMPDIR", "/tmp"),
        "esaml_xxe_" ++ integer_to_list(erlang:unique_integer([positive])) ++ ".txt"
    ]).

malicious_response(File) ->
    iolist_to_binary([
        "<?xml version=\"1.0\"?>",
        "<!DOCTYPE foo [<!ENTITY xxe SYSTEM \"file://", File, "\">]>",
        "<Response>&xxe;</Response>"
    ]).

internal_entity_response() ->
    <<"<!DOCTYPE foo [<!ENTITY xxe \"sensitive\">]><Response>&xxe;</Response>">>.
