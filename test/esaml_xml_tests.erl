%% esaml - SAML for erlang
%%
%% Distributed subject to the terms of the 2-clause BSD license, see
%% the LICENSE file in the root of the distribution.

-module(esaml_xml_tests).

-include_lib("eunit/include/eunit.hrl").
-include_lib("xmerl/include/xmerl.hrl").

-define(PROTOCOL, "urn:oasis:names:tc:SAML:2.0:protocol").
-define(ASSERTION, "urn:oasis:names:tc:SAML:2.0:assertion").

names_test() ->
    #xmlElement{
        name = "p:Response",
        nsinfo = {"p", "Response"},
        expanded_name = {'urn:oasis:names:tc:SAML:2.0:protocol', 'Response'},
        attributes = Attributes,
        content = [Default, Other]
    } = esaml_xml:scan(<<
        "<p:Response xmlns:p='" ?PROTOCOL "' xmlns:o='urn:other' Version='2.0' other='1' o:Version='3' xml:lang='en'>"
        "<Issuer xmlns='" ?ASSERTION "'/><o:Extra/>"
        "</p:Response>"
    >>),
    ?assertEqual(
        [
            {"xmlns:p", {"xmlns", "p"}, ?PROTOCOL},
            {"xmlns:o", {"xmlns", "o"}, "urn:other"},
            {'Version', 'Version', "2.0"},
            {"other", "other", "1"},
            {"o:Version", {"urn:other", 'Version'}, "3"},
            {"xml:lang", {'http://www.w3.org/XML/1998/namespace', "lang"}, "en"}
        ],
        [{N, E, V} || #xmlAttribute{name = N, expanded_name = E, value = V} <- Attributes]
    ),
    ?assertMatch(
        #xmlElement{
            name = 'Issuer',
            nsinfo = [],
            expanded_name = {'urn:oasis:names:tc:SAML:2.0:assertion', 'Issuer'}
        },
        Default
    ),
    ?assertMatch(
        #xmlElement{
            name = "o:Extra",
            expanded_name = {"urn:other", "Extra"},
            namespace = #xmlNamespace{default = [], nodes = [_, _]}
        },
        Other
    ).

text_test() ->
    Text = fun(Xml) -> [V || #xmlText{value = V} <- (esaml_xml:scan(Xml))#xmlElement.content] end,
    ?assertEqual(["Tom & <Jerry>"], Text(<<"<a>Tom &amp; <![CDATA[<Jerry>]]></a>">>)),
    ?assertEqual(["user", "name"], Text(<<"<a>user<!-- comment -->name</a>">>)),
    ?assertEqual([" \n", " "], Text(<<"<a> \n<b/> </a>">>)),
    ?assertEqual([[16#e9, 16#4e2d]], Text(<<"<a>\x{e9}\x{4e2d}</a>"/utf8>>)),
    ?assertEqual([[16#e9]], Text(<<"<?xml version='1.0' encoding='ISO-8859-1'?><a>", 16#e9, "</a>">>)).

rejected_documents_test_() ->
    [
        {Title, ?_assertError({invalid_xml, _}, esaml_xml:scan(Xml))}
     || {Title, Xml} <- [
            {"empty", <<>>},
            {"not xml", <<"text">>},
            {"not complete", <<"<a><b></b>">>},
            {"tags do not match", <<"<a></b>">>},
            {"doctype with an internal subset", <<"<!DOCTYPE a [<!ATTLIST a b CDATA 'c'>]><a/>">>},
            {"doctype with an external subset", <<"<!DOCTYPE a SYSTEM 'a.dtd'><a/>">>},
            {"undeclared prefix", <<"<p:a/>">>},
            {"undeclared attribute prefix", <<"<a p:b='1'/>">>},
            {"duplicate attribute", <<"<a b='1' b='2'/>">>},
            {"duplicate expanded attribute name", <<"<a xmlns:p='urn:x' xmlns:q='urn:x' p:b='1' q:b='2'/>">>},
            {"duplicate declaration", <<"<a xmlns:p='urn:1' xmlns:p='urn:2'/>">>}
        ]
    ].

tree_compatibility_test_() ->
    [
        {Title, ?_assertEqual(tree_view(scan_with_xmerl(Xml)), tree_view(esaml_xml:scan(Xml)))}
     || {Title, Xml} <- [
            {"namespace shadowing and restoration", <<
                "<Response xmlns='" ?PROTOCOL "' xmlns:v='urn:outer'>"
                "<Assertion ID='a' xmlns='" ?ASSERTION "' xmlns:v='urn:inner' v:ID='b'>"
                "<v:item/><local xmlns=''/><Issuer/></Assertion>"
                "<v:item/><Status/></Response>"
            >>},
            {"mixed content in document order", <<
                "<v:item xmlns:v='urn:vendor'>before &amp; after<!--comment-->"
                "middle<?note keep?><v:empty/>caf&#233;\r\nend</v:item>"
            >>}
        ]
    ].

%% Compare XML names by spelling, attributes and namespace bindings by name,
%% and children in document order. Omit scanner bookkeeping such as positions.
tree_view(#xmlElement{name = Name, expanded_name = Expanded, nsinfo = NsInfo,
                      namespace = #xmlNamespace{default = Default, nodes = Nodes},
                      attributes = Attrs, content = Content}) ->
    Bindings = lists:sort([{Prefix, name_string(Uri)} || {Prefix, Uri} <- Nodes]),
    {element, name_string(Name), name_string(Expanded), NsInfo, name_string(Default), Bindings,
        lists:sort([tree_view(A) || A <- Attrs]), lists:foldr(fun content_view/2, [], Content)};
tree_view(#xmlAttribute{name = Name, expanded_name = Expanded, nsinfo = NsInfo, value = Value}) ->
    {attribute, name_string(Name), name_string(Expanded), NsInfo, Value};
tree_view(#xmlComment{value = Value}) ->
    {comment, Value};
tree_view(#xmlPI{name = Name, value = Value}) ->
    {pi, name_string(Name), Value}.

%% The scanners can split adjacent text at different character references.
content_view(#xmlText{value = Value}, [{text, Next} | Rest]) ->
    [{text, Value ++ Next} | Rest];
content_view(#xmlText{value = Value}, Rest) ->
    [{text, Value} | Rest];
content_view(Node, Rest) ->
    [tree_view(Node) | Rest].

name_string({Namespace, Local}) -> {name_string(Namespace), name_string(Local)};
name_string(Name) when is_atom(Name) -> atom_to_list(Name);
name_string(Name) when is_list(Name) -> Name.

decode_compatibility_test_() ->
    [
        {Title, fun() ->
            {ok, Expected} = Decode(scan_with_xmerl(Xml)),
            ?assertEqual({ok, Expected}, Decode(esaml_xml:scan(Xml)))
        end}
     || {Title, Decode, Xml} <- [
            {"assertion with subject and audience restrictions", fun esaml:decode_assertion/1, <<
                "<a:Assertion xmlns:a='" ?ASSERTION "' Version='2.0' IssueInstant='2020-01-01T00:00:00Z'>"
                "<a:Subject><a:NameID>caf&#233;<![CDATA[@example.org]]></a:NameID>"
                "<a:SubjectConfirmation Method='urn:oasis:names:tc:SAML:2.0:cm:holder-of-key'>"
                "<a:SubjectConfirmationData Recipient='/login' NotOnOrAfter='2020-01-01T00:05:00Z'/>"
                "</a:SubjectConfirmation></a:Subject>"
                "<a:Conditions NotBefore='2020-01-01T00:00:00Z' NotOnOrAfter='2020-01-01T00:10:00Z'>"
                "<a:AudienceRestriction><a:Audience>urn:sp</a:Audience></a:AudienceRestriction>"
                "</a:Conditions></a:Assertion>"
            >>},
            {"logout request", fun esaml:decode_logout_request/1, <<
                "<p:LogoutRequest xmlns:p='" ?PROTOCOL "' xmlns='" ?ASSERTION "' "
                "Version='2.0' IssueInstant='2020-01-01T00:00:00Z' Destination='/logout' "
                "Reason='urn:oasis:names:tc:SAML:2.0:logout:admin'>"
                "<Issuer>idp</Issuer><NameID>user</NameID></p:LogoutRequest>"
            >>},
            {"logout response", fun esaml:decode_logout_response/1, <<
                "<LogoutResponse xmlns='" ?PROTOCOL "' Version='2.0' "
                "IssueInstant='2020-01-01T00:00:00Z' Destination='/logout'>"
                "<Issuer xmlns='" ?ASSERTION "'>idp</Issuer>"
                "<Status><StatusCode Value='urn:oasis:names:tc:SAML:2.0:status:Success'/></Status>"
                "</LogoutResponse>"
            >>}
        ]
    ].

%% xmerl_scan normalizes whitespace differently in these cases.
canonical_whitespace_test() ->
    Xml = <<"<a b='x\r\ny&#10; z'>user<!--comment--> name&#13;</a>">>,
    ?assertEqual("<a b=\"x y&#xA; z\">user name&#xD;</a>", xmerl_c14n:c14n(esaml_xml:scan(Xml), false)).

%% The prefix list must be found by XPath even when the IdP uses custom prefixes.
inclusive_namespaces_digest_test() ->
    Xml = <<
        "<Assertion xmlns='" ?ASSERTION "' xmlns:xs='http://www.w3.org/2001/XMLSchema'>"
        "<s:Signature xmlns:s='http://www.w3.org/2000/09/xmldsig#'>"
        "<s:SignedInfo><s:Reference><s:Transforms>"
        "<s:Transform Algorithm='http://www.w3.org/2001/10/xml-exc-c14n#'>"
        "<c:InclusiveNamespaces xmlns:c='http://www.w3.org/2001/10/xml-exc-c14n#' PrefixList='xs'/>"
        "</s:Transform></s:Transforms></s:Reference></s:SignedInfo></s:Signature>"
        "</Assertion>"
    >>,
    Expected = xmerl_dsig:digest(scan_with_xmerl(Xml)),
    WithoutPrefix = binary:replace(Xml, <<"PrefixList='xs'">>, <<"PrefixList=''">>),
    ?assertNotEqual(Expected, xmerl_dsig:digest(scan_with_xmerl(WithoutPrefix))),
    ?assertEqual(Expected, xmerl_dsig:digest(esaml_xml:scan(Xml))).

%% The canonical form must not depend on the parser
canonical_form_test_() ->
    [
        ?_assertEqual(
            xmerl_c14n:c14n(scan_with_xmerl(Xml), Comments, InclusiveNs),
            xmerl_c14n:c14n(esaml_xml:scan(Xml), Comments, InclusiveNs)
        )
     || Comments <- [true, false],
        InclusiveNs <- [[], ["x", "unused"]],
        Xml <- [
            <<"<?xml version='1.0' encoding='UTF-8'?>\n<!-- before --><a/>\n<?after it?><!-- after -->\n">>,
            <<"<a z='1' b=\"2 &quot; &lt; '\" ><c></c><d  /></a>">>,
            <<"<a>\n  <b> x &amp; y &#x4e2d; &gt; </b>\r\n\t<c><![CDATA[<&>]]>t</c></a>">>,
            <<"<a b=' x\ty\nz &#10;.'>\x{e9}\x{4e2d}</a>"/utf8>>,
            <<"<a><!-- c --><?target  some data ?><?empty?></a>">>,
            <<"<x:a xmlns:x='urn:x' xmlns:y='urn:y' xmlns:unused='urn:u' y:b='1' x:b='2' b='3'><y:c/><x:d xmlns:x='urn:x'/></x:a>">>,
            <<"<a xmlns='urn:default' xmlns:x='urn:x'><b x:c='1'/><x:d><e/></x:d><f xmlns=''><g/></f><h xmlns='urn:h'/></a>">>
        ]
    ].

%% An IdP can choose its own prefixes, and can add content that SAML does not define
signature_test() ->
    #{server_config := Config} = public_key:pkix_test_data(#{
        server_chain => #{root => [{key, {rsa, 2048, 65537}}], intermediates => [], peer => [{key, {rsa, 2048, 65537}}]},
        client_chain => #{root => [{key, {rsa, 2048, 65537}}], intermediates => [], peer => [{key, {rsa, 2048, 65537}}]}
    }),
    Cert = proplists:get_value(cert, Config),
    {KeyType, KeyDer} = proplists:get_value(key, Config),
    Key = public_key:der_decode(KeyType, KeyDer),
    Xml = <<
        "<p2:Response xmlns:p2='" ?PROTOCOL "' ID='r1' Version='2.0' IssueInstant='now' xmlns:vendor='urn:vendor' vendor:flag='yes'>"
        "<Assertion xmlns='" ?ASSERTION "' Version='2.0' IssueInstant='now'>"
        "<Subject><NameID>user \x{e9}</NameID><SubjectConfirmation><SubjectConfirmationData Recipient='me'/></SubjectConfirmation></Subject>"
        "<AttributeStatement><Attribute Name='group'><AttributeValue>a</AttributeValue><AttributeValue>b</AttributeValue></Attribute>"
        "<Attribute Name='nested'><AttributeValue><vendor:item kind='x'>c</vendor:item></AttributeValue></Attribute></AttributeStatement>"
        "</Assertion></p2:Response>"/utf8
    >>,
    Signed = unicode:characters_to_binary(
        xmerl:export_simple([xmerl_dsig:sign(scan_with_xmerl(Xml), Key, Cert)], xmerl_xml)
    ),
    Fingerprints = [crypto:hash(sha256, Cert)],
    Parsed = esaml_xml:scan(Signed),
    ?assertEqual(ok, xmerl_dsig:verify(Parsed, Fingerprints)),
    ?assertEqual(xmerl_dsig:digest(scan_with_xmerl(Signed)), xmerl_dsig:digest(Parsed)),
    {ok, Response} = esaml:decode_response(Parsed),
    ?assertEqual(esaml:decode_response(scan_with_xmerl(Signed)), {ok, Response}),
    ?assertNotEqual(nomatch, string:find(io_lib:format("~p", [Response]), "group")),
    lists:foreach(
        fun({From, To}) ->
            Changed = binary:replace(Signed, From, To, [global]),
            ?assertNotEqual(Signed, Changed),
            ?assertEqual({error, bad_digest}, xmerl_dsig:verify(esaml_xml:scan(Changed), Fingerprints))
        end,
        [
            {<<"vendor:item">>, <<"vendor:thing">>},
            {<<"vendor:flag">>, <<"vendor:other">>},
            {<<"kind=">>, <<"sort=">>},
            {<<"urn:vendor">>, <<"urn:changed">>},
            {<<"user ">>, <<"admin ">>}
        ]
    ).

scan_with_xmerl(Xml) ->
    {Doc, _} = xmerl_scan:string(binary_to_list(Xml), [{namespace_conformant, true}, {quiet, true}]),
    Doc.
